<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class Upstream
{
    public function __construct(
        private HttpClient $http,
        private Vault $vault,
        private Clock $clock,
        private Redactor $redactor,
    ) {
    }

    /**
     * @param array<string, mixed> $caller
     * @return array<string, mixed>
     */
    public function authenticate(Config $config, Grant $grant, SessionRecord $store, array $caller): array
    {
        $token = $this->exchange($config, $grant, $store, $caller, true);
        $view = $token->publicView($this->clock->now());
        $view['grant'] = $grant->name;
        $view['stored'] = true;
        unset($view['authenticated']);

        return $view;
    }

    /**
     * @return array<string, mixed>
     */
    public function status(Config $config, SessionRecord $store): array
    {
        $grants = [];
        foreach ($config->grants as $grant) {
            $token = $this->existing($config, $grant, $store);
            $view = [
                'grant_type' => $grant->grantType,
                'mode' => $grant->isAutomatic() ? 'server' : 'caller',
                'authenticated' => false,
            ];
            if ($grant->scope !== null) {
                $view['scope'] = $grant->scope;
            }
            if ($token instanceof TokenRecord && $token->cacheKey === $grant->cacheKey($config)) {
                $view = array_merge($view, $token->publicView($this->clock->now()));
            }
            $grants[$grant->name] = $view;
        }

        return ['grants' => $grants];
    }

    public function logout(Config $config, SessionRecord $store, ?string $grantName): void
    {
        if ($grantName !== null && !isset($config->grants[$grantName])) {
            throw new SafeException('Unknown grant "' . $grantName . '".');
        }
        foreach ($config->grants as $grant) {
            if ($grantName !== null && $grant->name !== $grantName) {
                continue;
            }
            unset($store->tokens[$grant->name]);
            if ($grant->isAutomatic()) {
                $this->vault->deleteAppToken($grant->cacheKey($config));
            }
        }
    }

    /**
     * @param array<string, mixed> $args
     * @return array{status: int, body: mixed, truncated: bool}
     */
    public function call(Config $config, Endpoint $endpoint, string $method, SessionRecord $store, array $args): array
    {
        $known = [];
        foreach ($endpoint->params as $param) {
            $known[$param->name] = $param;
        }
        foreach ($args as $key => $_value) {
            if (!is_string($key) || !isset($known[$key])) {
                throw new SafeException('Unknown parameter ' . (is_string($key) ? $key : 'invalid') . '.');
            }
        }

        $pathValues = [];
        $query = [];
        $bodyFields = [];
        $secrets = [];
        foreach ($endpoint->params as $param) {
            $applies = $param->in !== 'body' || in_array($method, ['POST', 'PUT', 'PATCH'], true);
            $present = array_key_exists($param->name, $args) && $args[$param->name] !== null;
            if (!$present) {
                if ($param->required && $applies) {
                    throw new SafeException('Missing required parameter ' . $param->name . '.');
                }
                continue;
            }
            if (!$applies) {
                throw new SafeException('Parameter ' . $param->name . ' is not accepted by ' . $method . '.');
            }
            $value = $this->coerce($param, $args[$param->name]);
            if ($param->in === 'path') {
                $this->assertPathSegment((string) $value);
                $pathValues[$param->name] = (string) $value;
            } elseif ($param->in === 'query') {
                $query[$param->name] = $this->queryValue($value);
            } else {
                $bodyFields[$param->name] = $value;
                if ($param->secret && is_string($value)) {
                    $secrets[] = $value;
                }
            }
        }

        $path = preg_replace_callback(
            '/\{([A-Za-z_][A-Za-z0-9_]*)\}/',
            static function (array $match) use ($pathValues): string {
                $name = $match[1];
                if (!isset($pathValues[$name])) {
                    throw new SafeException('Missing required parameter ' . $name . '.');
                }

                return rawurlencode($pathValues[$name]);
            },
            $endpoint->path
        );
        if (!is_string($path) || str_contains($path, '{')) {
            throw new SafeException('The request path is invalid.');
        }

        $url = $config->endpointUrl($path);
        if ($query !== []) {
            $url .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }
        $this->assertPinned($config->baseUrl, $url);

        $token = null;
        if ($endpoint->auth !== 'none') {
            $grant = $config->grant($endpoint->auth);
            $token = $this->ensure($config, $grant, $store, [], false);
            $secrets[] = $token->accessToken;
            if ($token->refreshToken !== null) {
                $secrets[] = $token->refreshToken;
            }
        }

        $payload = null;
        if ($bodyFields !== []) {
            $payload = Json::encode($bodyFields);
        }
        $result = $this->request($method, $url, $payload, $token, $config, $secrets);
        if ($result->status === 401 && $token instanceof TokenRecord && $endpoint->auth !== 'none') {
            $grant = $config->grant($endpoint->auth);
            $token = $this->ensure($config, $grant, $store, [], true);
            $secrets[] = $token->accessToken;
            $result = $this->request($method, $url, $payload, $token, $config, $secrets);
        }

        return $this->present($result, $secrets);
    }

    /**
     * @param array<string, mixed> $caller
     */
    private function ensure(Config $config, Grant $grant, SessionRecord $store, array $caller, bool $force): TokenRecord
    {
        $cacheKey = $grant->cacheKey($config);
        $existing = $this->existing($config, $grant, $store);
        if ($existing instanceof TokenRecord && $existing->cacheKey !== $cacheKey) {
            $existing = null;
        }
        $now = $this->clock->now();
        if (!$force && $existing instanceof TokenRecord && !$existing->expired($now)) {
            return $existing;
        }
        if ($existing instanceof TokenRecord && $existing->refreshToken !== null && ($force || $existing->expired($now))) {
            try {
                return $this->refresh($config, $grant, $store, $existing);
            } catch (SafeException) {
                $this->forget($config, $grant, $store);
                if (!$grant->isAutomatic()) {
                    throw new SafeException('The "' . $grant->name . '" grant expired. Call oauth_authenticate again.');
                }
            }
        }
        if (!$grant->isAutomatic()) {
            $message = $existing instanceof TokenRecord
                ? 'The "' . $grant->name . '" grant was rejected. Call oauth_authenticate again.'
                : 'This tool requires the "' . $grant->name . '" grant. Call oauth_authenticate with grant "' . $grant->name . '" first.';
            throw new SafeException($message);
        }

        return $this->exchange($config, $grant, $store, $caller, $force);
    }

    /**
     * @param array<string, mixed> $caller
     */
    private function exchange(Config $config, Grant $grant, SessionRecord $store, array $caller, bool $force): TokenRecord
    {
        unset($force);
        $fields = ['grant_type' => $grant->grantType];
        if ($grant->scope !== null && $grant->scope !== '') {
            $fields['scope'] = $grant->scope;
        }
        $secrets = [];
        foreach ($grant->params as $param) {
            $value = $this->credential($param, $caller);
            if ($value === null) {
                continue;
            }
            $checked = $this->coerce($param, $value);
            $fields[$param->name] = $checked;
            if ($param->secret && is_string($checked)) {
                $secrets[] = $checked;
            }
        }
        $basic = null;
        if ($grant->useClientAuth) {
            $basic = $this->applyClient($config, $grant, $fields, $secrets);
        } elseif ($grant->clientAuth === 'basic') {
            $basic = $this->basicFromFields($fields, $secrets);
        }

        $token = $this->tokenRequest($config, $fields, $basic, $secrets, $grant->cacheKey($config));
        $this->save($config, $grant, $store, $token);

        return $token;
    }

    private function refresh(Config $config, Grant $grant, SessionRecord $store, TokenRecord $existing): TokenRecord
    {
        if ($existing->refreshToken === null) {
            throw new SafeException('The token cannot be refreshed.');
        }
        $fields = [
            'grant_type' => 'refresh_token',
            'refresh_token' => $existing->refreshToken,
        ];
        if ($grant->scope !== null && $grant->scope !== '') {
            $fields['scope'] = $grant->scope;
        }
        $secrets = [$existing->refreshToken, $existing->accessToken];
        $basic = null;
        if ($grant->useClientAuth || $grant->clientAuth === 'basic') {
            if ($grant->clientGrant !== null || $grant->grantType === 'client_credentials') {
                $basic = $this->applyClient($config, $grant, $fields, $secrets);
            }
        }
        $token = $this->tokenRequest($config, $fields, $basic, $secrets, $grant->cacheKey($config));
        if ($token->refreshToken === null) {
            $token = new TokenRecord(
                $token->accessToken,
                $existing->refreshToken,
                $token->expiresAt,
                $token->tokenType,
                $token->scope,
                $token->cacheKey,
            );
        }
        $this->save($config, $grant, $store, $token);

        return $token;
    }

    /**
     * @param array<string, mixed> $fields
     * @param list<string> $secrets
     */
    private function applyClient(Config $config, Grant $grant, array &$fields, array &$secrets): ?string
    {
        $source = $grant->grantType === 'client_credentials' ? $grant : ($grant->clientGrant !== null ? $config->grant($grant->clientGrant) : null);
        if (!$source instanceof Grant) {
            throw new SafeException('Client authentication is not configured.');
        }
        $id = null;
        $secret = null;
        foreach ($source->params as $param) {
            if ($param->source !== 'env') {
                continue;
            }
            $value = Env::get((string) $param->env);
            if ($value === null) {
                if ($param->required) {
                    throw new SafeException('Missing server credential "' . $param->env . '" for grant "' . $source->name . '".');
                }
                continue;
            }
            $checked = $this->coerce($param, $value);
            if ($param->name === 'client_id' && is_string($checked)) {
                $id = $checked;
            }
            if ($param->name === 'client_secret' && is_string($checked)) {
                $secret = $checked;
                $secrets[] = $checked;
            }
        }
        if ($id === null || $secret === null) {
            throw new SafeException('Client id and client secret are not configured for grant "' . $source->name . '".');
        }
        if ($grant->clientAuth === 'basic' || $source->clientAuth === 'basic') {
            return 'Basic ' . base64_encode(rawurlencode($id) . ':' . rawurlencode($secret));
        }
        $fields['client_id'] = $id;
        $fields['client_secret'] = $secret;

        return null;
    }

    /**
     * @param array<string, mixed> $fields
     * @param list<string> $secrets
     */
    private function basicFromFields(array &$fields, array &$secrets): string
    {
        $id = $fields['client_id'] ?? null;
        $secret = $fields['client_secret'] ?? null;
        if (!is_string($id) || !is_string($secret)) {
            throw new SafeException('client_auth basic requires client_id and client_secret.');
        }
        unset($fields['client_id'], $fields['client_secret']);
        $secrets[] = $secret;

        return 'Basic ' . base64_encode(rawurlencode($id) . ':' . rawurlencode($secret));
    }

    /**
     * @param array<string, mixed> $caller
     */
    private function credential(Param $param, array $caller): mixed
    {
        if ($param->source === 'env') {
            $value = Env::get((string) $param->env);
            if ($value === null) {
                if ($param->required) {
                    throw new SafeException('Missing server credential "' . $param->env . '".');
                }

                return null;
            }

            return $value;
        }
        if (!array_key_exists($param->name, $caller) || $caller[$param->name] === null) {
            if ($param->required) {
                throw new SafeException('Missing required parameter ' . $param->name . '.');
            }

            return null;
        }

        return $caller[$param->name];
    }

    /**
     * @param array<string, string|int|float|bool> $fields
     * @param list<string> $secrets
     */
    private function tokenRequest(Config $config, array $fields, ?string $basic, array $secrets, string $cacheKey): TokenRecord
    {
        $headers = [
            'Accept' => 'application/json',
            'Content-Type' => 'application/x-www-form-urlencoded',
        ];
        if ($basic !== null) {
            $headers['Authorization'] = $basic;
        }
        $url = $config->tokenUrl();
        $this->assertPinned($config->baseUrl, $url);
        $body = http_build_query($fields, '', '&', PHP_QUERY_RFC3986);
        try {
            $result = $this->http->send('POST', $url, $headers, $body, $config->timeoutSeconds, 65536);
        } catch (SafeException $error) {
            throw $error;
        }
        if ($result->status < 200 || $result->status >= 300) {
            throw new SafeException('Token request failed (' . $this->oauthError($result->body, $secrets) . ').');
        }
        $data = $this->decodeTokenBody($result->body);
        $access = $data['access_token'] ?? null;
        if (!is_string($access) || preg_match('/\A[\x21-\x7E]{1,8192}\z/', $access) !== 1) {
            throw new SafeException('Token endpoint returned an unusable access token.');
        }
        $type = $data['token_type'] ?? 'Bearer';
        if (!is_string($type) || strcasecmp($type, 'Bearer') !== 0) {
            throw new SafeException('Token endpoint returned an unsupported token type.');
        }
        $refresh = $data['refresh_token'] ?? null;
        if ($refresh !== null && (!is_string($refresh) || preg_match('/\A[\x21-\x7E]{1,8192}\z/', $refresh) !== 1)) {
            throw new SafeException('Token endpoint returned an unusable refresh token.');
        }
        $expiresAt = 0;
        if (isset($data['expires_in']) && is_numeric($data['expires_in'])) {
            $seconds = (int) $data['expires_in'];
            if ($seconds < 1) {
                $seconds = 1;
            }
            if ($seconds > 31536000) {
                $seconds = 31536000;
            }
            $expiresAt = $this->clock->now() + $seconds;
        }
        $scope = '';
        if (isset($data['scope']) && is_string($data['scope']) && preg_match('/\A[\x21-\x7E ]{0,512}\z/', $data['scope']) === 1) {
            $scope = $data['scope'];
        }

        return new TokenRecord($access, is_string($refresh) ? $refresh : null, $expiresAt, 'Bearer', $scope, $cacheKey);
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeTokenBody(string $body): array
    {
        try {
            $data = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            $data = [];
            parse_str($body, $data);
        }
        if (!is_array($data) || array_is_list($data)) {
            throw new SafeException('Token endpoint returned an unreadable response.');
        }

        return $data;
    }

    /**
     * @param list<string> $secrets
     */
    private function oauthError(string $body, array $secrets): string
    {
        $code = 'request_failed';
        try {
            $data = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
            if (is_array($data) && isset($data['error']) && is_string($data['error']) && preg_match('/\A[a-z0-9_]{1,64}\z/', $data['error']) === 1) {
                $code = $data['error'];
            }
        } catch (\JsonException) {
            $code = 'request_failed';
        }
        unset($secrets);

        return $code;
    }

    /**
     * @param list<string> $secrets
     */
    private function request(string $method, string $url, ?string $body, ?TokenRecord $token, Config $config, array $secrets): HttpResult
    {
        $headers = ['Accept' => 'application/json'];
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
        }
        if ($token instanceof TokenRecord) {
            $headers['Authorization'] = 'Bearer ' . $token->accessToken;
        }
        $result = $this->http->send($method, $url, $headers, $body, $config->timeoutSeconds, $config->maxResponseBytes);
        if ($result->status >= 300 && $result->status < 400) {
            throw new SafeException('The API redirected this request. Redirects are blocked so the access token stays on the configured host.');
        }
        unset($secrets);

        return $result;
    }

    /**
     * @param list<string> $secrets
     * @return array{status: int, body: mixed, truncated: bool}
     */
    private function present(HttpResult $result, array $secrets): array
    {
        $body = $this->redactor->redact($result->body, $secrets);
        $decoded = null;
        if (!$result->truncated && $body !== '') {
            try {
                $decoded = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $decoded = null;
            }
        }
        if (is_array($decoded) || is_string($decoded) || is_int($decoded) || is_float($decoded) || is_bool($decoded)) {
            $value = $this->redactor->redactValue($decoded, $secrets);
        } elseif ($body === '') {
            $value = null;
        } else {
            $value = $body;
        }

        return [
            'status' => $result->status,
            'body' => $value,
            'truncated' => $result->truncated,
        ];
    }

    private function existing(Config $config, Grant $grant, SessionRecord $store): ?TokenRecord
    {
        if ($grant->isAutomatic()) {
            return $this->vault->readAppToken($grant->cacheKey($config));
        }

        return $store->tokens[$grant->name] ?? null;
    }

    private function save(Config $config, Grant $grant, SessionRecord $store, TokenRecord $token): void
    {
        if ($grant->isAutomatic()) {
            $this->vault->writeAppToken($grant->cacheKey($config), $token);
            return;
        }
        $store->tokens[$grant->name] = $token;
    }

    private function forget(Config $config, Grant $grant, SessionRecord $store): void
    {
        unset($store->tokens[$grant->name]);
        if ($grant->isAutomatic()) {
            $this->vault->deleteAppToken($grant->cacheKey($config));
        }
    }

    private function coerce(Param $param, mixed $value): string|int|float|bool
    {
        if (is_array($value)) {
            throw new SafeException('Parameter ' . $param->name . ' must be a ' . $param->type . '.');
        }
        return match ($param->type) {
            'string' => $this->coerceString($param, $value),
            'integer' => $this->coerceInt($param, $value),
            'number' => $this->coerceNumber($param, $value),
            'boolean' => $this->coerceBool($param, $value),
            default => throw new SafeException('Parameter ' . $param->name . ' is not usable.'),
        };
    }

    private function coerceString(Param $param, mixed $value): string
    {
        if (!is_string($value)) {
            throw new SafeException('Parameter ' . $param->name . ' must be a string.');
        }
        if (strlen($value) > $param->maxLength) {
            throw new SafeException('Parameter ' . $param->name . ' is too long.');
        }
        if (!mb_check_encoding($value, 'UTF-8')) {
            throw new SafeException('Parameter ' . $param->name . ' must be UTF-8.');
        }
        if ($param->in !== 'body' && preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            throw new SafeException('Parameter ' . $param->name . ' contains a control character.');
        }
        if ($param->in === 'body' && preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value) === 1) {
            throw new SafeException('Parameter ' . $param->name . ' contains a control character.');
        }
        if ($param->regex === null) {
            throw new SafeException('Parameter ' . $param->name . ' has no pattern.');
        }
        $previous = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '10000');
        $matched = preg_match($param->regex, $value);
        $error = preg_last_error();
        ini_set('pcre.backtrack_limit', (string) $previous);
        if ($matched !== 1 || $error !== PREG_NO_ERROR) {
            throw new SafeException('Parameter ' . $param->name . ' does not match the required pattern.');
        }

        return $value;
    }

    private function coerceInt(Param $param, mixed $value): int
    {
        if (is_int($value)) {
            $int = $value;
        } elseif (is_string($value) && preg_match('/\A-?(?:0|[1-9]\d*)\z/', $value) === 1) {
            $int = (int) $value;
            if ((string) $int !== $value) {
                throw new SafeException('Parameter ' . $param->name . ' is out of range.');
            }
        } else {
            throw new SafeException('Parameter ' . $param->name . ' must be an integer.');
        }
        if (abs($int) > 1000000000) {
            throw new SafeException('Parameter ' . $param->name . ' is out of range.');
        }
        if ($param->minimum !== null && $int < $param->minimum) {
            throw new SafeException('Parameter ' . $param->name . ' is below the minimum.');
        }
        if ($param->maximum !== null && $int > $param->maximum) {
            throw new SafeException('Parameter ' . $param->name . ' is above the maximum.');
        }

        return $int;
    }

    private function coerceNumber(Param $param, mixed $value): float
    {
        if (is_int($value)) {
            $number = (float) $value;
        } elseif (is_float($value) && is_finite($value)) {
            $number = $value;
        } else {
            throw new SafeException('Parameter ' . $param->name . ' must be a number.');
        }
        if (abs($number) > 1000000000) {
            throw new SafeException('Parameter ' . $param->name . ' is out of range.');
        }
        if ($param->minimum !== null && $number < $param->minimum) {
            throw new SafeException('Parameter ' . $param->name . ' is below the minimum.');
        }
        if ($param->maximum !== null && $number > $param->maximum) {
            throw new SafeException('Parameter ' . $param->name . ' is above the maximum.');
        }

        return $number;
    }

    private function coerceBool(Param $param, mixed $value): bool
    {
        if (!is_bool($value)) {
            throw new SafeException('Parameter ' . $param->name . ' must be a boolean.');
        }
        unset($param);

        return $value;
    }

    private function assertPathSegment(string $value): void
    {
        if ($value === '' || $value === '.' || $value === '..' || preg_match('/[\x00-\x20\x7F%\\\\\/?#&+]/', $value) === 1) {
            throw new SafeException('A path parameter contains a character that is not allowed.');
        }
    }

    private function queryValue(string|int|float|bool $value): string
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        return (string) $value;
    }

    private function assertPinned(string $baseUrl, string $url): void
    {
        $base = parse_url($baseUrl);
        $target = parse_url($url);
        if (!is_array($base) || !is_array($target)) {
            throw new SafeException('The request URL is invalid.');
        }
        $sameScheme = strtolower((string) ($base['scheme'] ?? '')) === strtolower((string) ($target['scheme'] ?? ''));
        $sameHost = strtolower((string) ($base['host'] ?? '')) === strtolower((string) ($target['host'] ?? ''));
        $samePort = ($base['port'] ?? null) === ($target['port'] ?? null);
        if (!$sameScheme || !$sameHost || !$samePort || isset($target['user']) || isset($target['pass'])) {
            throw new SafeException('The request URL escaped the configured host.');
        }
    }
}
