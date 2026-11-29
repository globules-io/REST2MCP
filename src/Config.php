<?php

declare(strict_types=1);

namespace Rest2Mcp;

final readonly class Param
{
    /**
     * @param 'path'|'query'|'body'|'form' $in
     * @param 'string'|'integer'|'number'|'boolean' $type
     * @param 'caller'|'env' $source
     */
    public function __construct(
        public string $name,
        public string $in,
        public bool $required,
        public string $type,
        public ?string $pattern,
        public ?string $regex,
        public ?float $minimum,
        public ?float $maximum,
        public int $maxLength,
        public string $source,
        public ?string $env,
        public bool $secret,
        public string $description,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function schema(): array
    {
        $schema = [
            'type' => $this->type,
            'description' => $this->description !== ''
                ? $this->description
                : $this->name,
        ];
        if ($this->type === 'string' && $this->pattern !== null) {
            $schema['pattern'] = self::schemaPattern($this->pattern);
        }
        if ($this->minimum !== null) {
            $schema['minimum'] = $this->type === 'integer' ? (int) $this->minimum : $this->minimum;
        }
        if ($this->maximum !== null) {
            $schema['maximum'] = $this->type === 'integer' ? (int) $this->maximum : $this->maximum;
        }
        if ($this->secret) {
            $schema['writeOnly'] = true;
        }
        if ($this->maxLength > 0 && $this->type === 'string') {
            $schema['maxLength'] = $this->maxLength;
        }

        return $schema;
    }

    public static function schemaPattern(string $pattern): string
    {
        return '^(?:' . $pattern . ')$';
    }
}

final readonly class Grant
{
    /**
     * @param 'client_credentials'|'password'|'refresh_token' $grantType
     * @param 'body'|'basic' $clientAuth
     * @param list<Param> $params
     */
    public function __construct(
        public string $name,
        public string $grantType,
        public ?string $scope,
        public string $clientAuth,
        public bool $useClientAuth,
        public ?string $clientGrant,
        public array $params,
    ) {
    }

    public function isAutomatic(): bool
    {
        if ($this->params === []) {
            return false;
        }
        foreach ($this->params as $param) {
            if ($param->required && $param->source !== 'env') {
                return false;
            }
        }

        return true;
    }

    public function cacheKey(Config $config): string
    {
        $material = $config->baseUrl . "\n" . $config->tokenPath . "\n" . $this->grantType . "\n" . ($this->scope ?? '') . "\n" . $this->clientAuth;
        foreach ($this->params as $param) {
            $material .= "\n" . $param->name . '=' . $param->source . ':' . ($param->env ?? '');
        }

        return hash('sha256', $material);
    }
}

final readonly class Endpoint
{
    /**
     * @param list<string> $methods
     * @param list<Param> $params
     */
    public function __construct(
        public string $name,
        public string $description,
        public string $path,
        public array $methods,
        public string $auth,
        public array $params,
    ) {
    }

    public function toolName(string $method): string
    {
        return strtolower($method) . '_' . $this->name;
    }
}

final readonly class Config
{
    /**
     * @param array<string, Grant> $grants
     * @param list<Endpoint> $endpoints
     */
    public function __construct(
        public string $name,
        public string $description,
        public string $baseUrl,
        public int $timeoutSeconds,
        public int $maxResponseBytes,
        public ?string $tokenPath,
        public array $grants,
        public array $endpoints,
        public string $extraInstructions,
    ) {
    }

    public static function load(string $path): self
    {
        if (!is_file($path)) {
            throw new ConfigException('api.json was not found.');
        }
        $size = filesize($path);
        if ($size === false || $size > 524288) {
            throw new ConfigException('api.json is missing or larger than 512KB.');
        }
        $raw = file_get_contents($path);
        if (!is_string($raw)) {
            throw new ConfigException('api.json could not be read.');
        }
        if (str_starts_with($raw, "\xEF\xBB\xBF")) {
            $raw = substr($raw, 3);
        }
        $trim = ltrim($raw);
        if ($trim === '' || $trim[0] !== '{') {
            throw new ConfigException('api.json must be a JSON object.');
        }
        try {
            $data = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new ConfigException('api.json is not valid JSON.');
        }
        if (!is_array($data) || (array_is_list($data) && $data !== [])) {
            throw new ConfigException('api.json must be a JSON object.');
        }
        if (array_is_list($data)) {
            $data = [];
        }

        return self::fromArray($data);
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        self::unknown($data, ['name', 'description', 'base_url', 'timeout_seconds', 'max_response_bytes', 'instructions', 'oauth', 'endpoints'], '');

        $name = self::string($data, 'name', '', true);
        if (preg_match('/\A[a-z0-9][a-z0-9-]{0,48}\z/', $name) !== 1) {
            throw new ConfigException('/name must be 1-49 characters of lowercase letters, digits, and hyphens.');
        }

        $description = self::string($data, 'description', '', false);
        if (strlen($description) > 2000) {
            throw new ConfigException('/description is too long.');
        }
        $extra = self::string($data, 'instructions', '', false);
        if (strlen($extra) > 2000) {
            throw new ConfigException('/instructions is too long.');
        }

        $baseUrl = self::normalizeBaseUrl(self::string($data, 'base_url', '', true));
        $timeout = self::int($data, 'timeout_seconds', '', 20, 1, 60);
        $maxBytes = self::int($data, 'max_response_bytes', '', 1048576, 1024, 5000000);

        $tokenPath = null;
        $grants = [];
        if (array_key_exists('oauth', $data)) {
            if (!is_array($data['oauth']) || array_is_list($data['oauth'])) {
                throw new ConfigException('/oauth must be an object.');
            }
            self::unknown($data['oauth'], ['token_path', 'grants'], '/oauth');
            $tokenPath = self::absolutePath(self::string($data['oauth'], 'token_path', '/oauth', true), '/oauth/token_path');
            if (!isset($data['oauth']['grants']) || !is_array($data['oauth']['grants']) || array_is_list($data['oauth']['grants'])) {
                throw new ConfigException('/oauth/grants must be an object.');
            }
            foreach ($data['oauth']['grants'] as $grantName => $grantData) {
                if (!is_string($grantName) || preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $grantName) !== 1) {
                    throw new ConfigException('/oauth/grants has an invalid grant name.');
                }
                if (!is_array($grantData) || array_is_list($grantData)) {
                    throw new ConfigException('/oauth/grants/' . $grantName . ' must be an object.');
                }
                $grants[$grantName] = self::parseGrant($grantName, $grantData);
            }
            if ($grants === []) {
                throw new ConfigException('/oauth/grants must declare at least one grant.');
            }
        }

        foreach ($grants as $grant) {
            if (!$grant->useClientAuth) {
                continue;
            }
            $client = self::clientGrant($grants, $grant);
            if (!$client instanceof Grant) {
                throw new ConfigException('/oauth/grants/' . $grant->name . ' sets use_client_auth but no client_credentials grant has env client_id and client_secret.');
            }
        }

        $grants = self::linkClientGrants($grants);

        if (!isset($data['endpoints']) || !is_array($data['endpoints']) || !array_is_list($data['endpoints'])) {
            throw new ConfigException('/endpoints must be an array.');
        }
        if (count($data['endpoints']) > 200) {
            throw new ConfigException('/endpoints has too many entries.');
        }

        $endpoints = [];
        $toolNames = [];
        foreach ($data['endpoints'] as $index => $endpointData) {
            $pointer = '/endpoints/' . $index;
            if (!is_array($endpointData) || array_is_list($endpointData)) {
                throw new ConfigException($pointer . ' must be an object.');
            }
            $endpoint = self::endpoint($endpointData, $pointer, $grants);
            $endpoints[] = $endpoint;
            foreach ($endpoint->methods as $method) {
                $tool = $endpoint->toolName($method);
                if (isset($toolNames[$tool]) || in_array($tool, ['oauth_authenticate', 'oauth_status', 'oauth_logout'], true)) {
                    throw new ConfigException($pointer . ' produces a duplicate tool name ' . $tool . '.');
                }
                $toolNames[$tool] = true;
            }
        }

        return new self($name, $description, $baseUrl, $timeout, $maxBytes, $tokenPath, $grants, $endpoints, $extra);
    }

    public function grant(string $name): Grant
    {
        if (!isset($this->grants[$name])) {
            throw new SafeException('Unknown grant "' . $name . '".');
        }

        return $this->grants[$name];
    }

    public function tokenUrl(): string
    {
        if ($this->tokenPath === null) {
            throw new SafeException('OAuth is not configured.');
        }
        $parts = parse_url($this->baseUrl);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new SafeException('Configured base URL is invalid.');
        }
        $host = self::bracketHost((string) $parts['host']);
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';

        return $parts['scheme'] . '://' . $host . $port . $this->tokenPath;
    }

    public function endpointUrl(string $path): string
    {
        return rtrim($this->baseUrl, '/') . $path;
    }

    public function instructions(): string
    {
        $host = (string) parse_url($this->baseUrl, PHP_URL_HOST);
        $lines = [
            'This server is a locked bridge to the REST API at ' . $host . '.',
            'Call only the tools listed for you. Undeclared URLs, methods, and fields are rejected.',
            'Access tokens stay on this server. Do not ask for, repeat, or invent access tokens, refresh tokens, or client secrets.',
        ];
        if ($this->description !== '') {
            $lines[] = $this->description;
        }
        $caller = [];
        $server = [];
        foreach ($this->grants as $grant) {
            if ($grant->isAutomatic()) {
                $server[] = $grant->name;
            } else {
                $caller[] = $grant->name;
            }
        }
        if ($server !== []) {
            $lines[] = 'Server credentials already cover these grants: ' . implode(', ', $server) . '.';
        }
        if ($caller !== []) {
            $lines[] = 'Call oauth_authenticate before a tool that needs one of these grants: ' . implode(', ', $caller) . '.';
            $lines[] = 'Passwords sent to oauth_authenticate are forwarded once and are not stored. Do not repeat them in later messages.';
        }
        $lines[] = 'oauth_status reports whether a grant is signed in. oauth_logout drops stored tokens.';
        if ($this->extraInstructions !== '') {
            $lines[] = $this->extraInstructions;
        }

        return implode(' ', $lines);
    }

    /**
     * @param array<string, Grant> $grants
     */
    private static function parseGrant(string $name, array $data): Grant
    {
        $pointer = '/oauth/grants/' . $name;
        self::unknown($data, ['grant_type', 'scope', 'client_auth', 'use_client_auth', 'params'], $pointer);
        $type = self::string($data, 'grant_type', $pointer, true);
        if (!in_array($type, ['client_credentials', 'password', 'refresh_token'], true)) {
            throw new ConfigException($pointer . '/grant_type must be client_credentials, password, or refresh_token.');
        }
        $scope = null;
        if (array_key_exists('scope', $data) && $data['scope'] !== null && $data['scope'] !== '') {
            $scope = self::string($data, 'scope', $pointer, true);
            if (preg_match('/\A[\x21-\x7E ]{1,256}\z/', $scope) !== 1) {
                throw new ConfigException($pointer . '/scope has unsupported characters.');
            }
        }
        $clientAuth = self::string($data, 'client_auth', $pointer, false);
        if ($clientAuth === '') {
            $clientAuth = 'body';
        }
        if (!in_array($clientAuth, ['body', 'basic'], true)) {
            throw new ConfigException($pointer . '/client_auth must be body or basic.');
        }
        $useClient = false;
        if (array_key_exists('use_client_auth', $data)) {
            if (!is_bool($data['use_client_auth'])) {
                throw new ConfigException($pointer . '/use_client_auth must be a boolean.');
            }
            $useClient = $data['use_client_auth'];
        }
        if ($type === 'client_credentials' && $useClient) {
            throw new ConfigException($pointer . ' cannot combine client_credentials with use_client_auth.');
        }
        if (!isset($data['params']) || !is_array($data['params']) || !array_is_list($data['params']) || $data['params'] === []) {
            throw new ConfigException($pointer . '/params must be a non-empty array.');
        }
        if (count($data['params']) > 20) {
            throw new ConfigException($pointer . '/params has too many entries.');
        }
        $params = [];
        $seen = [];
        foreach ($data['params'] as $index => $paramData) {
            $paramPointer = $pointer . '/params/' . $index;
            if (!is_array($paramData) || array_is_list($paramData)) {
                throw new ConfigException($paramPointer . ' must be an object.');
            }
            $param = self::oauthParam($paramData, $paramPointer);
            if (isset($seen[$param->name]) || in_array($param->name, ['grant_type', 'scope'], true)) {
                throw new ConfigException($paramPointer . ' uses a reserved or duplicate name.');
            }
            $seen[$param->name] = true;
            $params[] = $param;
        }

        return new Grant($name, $type, $scope, $clientAuth, $useClient, null, $params);
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function oauthParam(array $data, string $pointer): Param
    {
        self::unknown($data, ['name', 'required', 'type', 'pattern', 'minimum', 'maximum', 'max_length', 'source', 'env', 'secret', 'description'], $pointer);
        $name = self::paramName($data, $pointer);
        $required = self::bool($data, 'required', $pointer, true);
        $secret = self::bool($data, 'secret', $pointer, false);
        $source = self::string($data, 'source', $pointer, false);
        if ($source === '') {
            $source = 'caller';
        }
        if (!in_array($source, ['caller', 'env'], true)) {
            throw new ConfigException($pointer . '/source must be caller or env.');
        }
        $env = null;
        if ($source === 'env') {
            $env = self::string($data, 'env', $pointer, true);
            if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/', $env) !== 1) {
                throw new ConfigException($pointer . '/env must be an environment variable name.');
            }
        } elseif (array_key_exists('env', $data)) {
            throw new ConfigException($pointer . '/env is only valid when source is env.');
        }
        $type = self::string($data, 'type', $pointer, false);
        if ($type === '') {
            $type = 'string';
        }
        [$pattern, $regex, $minimum, $maximum, $maxLength] = self::typeRules($data, $pointer, $type, true);

        return new Param($name, 'form', $required, $type, $pattern, $regex, $minimum, $maximum, $maxLength, $source, $env, $secret, self::string($data, 'description', $pointer, false));
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, Grant> $grants
     */
    private static function endpoint(array $data, string $pointer, array $grants): Endpoint
    {
        self::unknown($data, ['name', 'description', 'path', 'methods', 'auth', 'params'], $pointer);
        $name = self::string($data, 'name', $pointer, true);
        if (preg_match('/\A[a-z][a-z0-9_]{0,40}\z/', $name) !== 1) {
            throw new ConfigException($pointer . '/name must be lowercase letters, digits, and underscores.');
        }
        $description = self::string($data, 'description', $pointer, true);
        if (strlen($description) > 2000) {
            throw new ConfigException($pointer . '/description is too long.');
        }
        $path = self::absolutePath(self::string($data, 'path', $pointer, true), $pointer . '/path');
        if (!isset($data['methods']) || !is_array($data['methods']) || !array_is_list($data['methods']) || $data['methods'] === []) {
            throw new ConfigException($pointer . '/methods must be a non-empty array.');
        }
        $methods = [];
        foreach ($data['methods'] as $method) {
            if (!is_string($method) || !in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'], true)) {
                throw new ConfigException($pointer . '/methods contains an unsupported method.');
            }
            if (in_array($method, $methods, true)) {
                throw new ConfigException($pointer . '/methods contains a duplicate.');
            }
            $methods[] = $method;
        }
        $auth = self::string($data, 'auth', $pointer, true);
        if ($auth !== 'none' && !isset($grants[$auth])) {
            throw new ConfigException($pointer . '/auth must be none or a declared grant name.');
        }

        $params = [];
        $rawParams = $data['params'] ?? [];
        if (!is_array($rawParams) || !array_is_list($rawParams)) {
            throw new ConfigException($pointer . '/params must be an array.');
        }
        if (count($rawParams) > 50) {
            throw new ConfigException($pointer . '/params has too many entries.');
        }
        $seen = [];
        foreach ($rawParams as $index => $paramData) {
            $paramPointer = $pointer . '/params/' . $index;
            if (!is_array($paramData) || array_is_list($paramData)) {
                throw new ConfigException($paramPointer . ' must be an object.');
            }
            $param = self::endpointParam($paramData, $paramPointer, $path);
            if (isset($seen[$param->name])) {
                throw new ConfigException($paramPointer . ' uses a duplicate name.');
            }
            $seen[$param->name] = true;
            $params[] = $param;
        }

        preg_match_all('/\{([A-Za-z_][A-Za-z0-9_]*)\}/', $path, $matches);
        $placeholders = $matches[1];
        if (count($placeholders) !== count(array_unique($placeholders))) {
            throw new ConfigException($pointer . '/path repeats a placeholder.');
        }
        foreach ($placeholders as $placeholder) {
            $found = null;
            foreach ($params as $param) {
                if ($param->name === $placeholder) {
                    $found = $param;
                    break;
                }
            }
            if (!$found instanceof Param || $found->in !== 'path' || !$found->required) {
                throw new ConfigException($pointer . '/path placeholder {' . $placeholder . '} needs a required path parameter.');
            }
        }
        foreach ($params as $param) {
            if ($param->in === 'path' && !in_array($param->name, $placeholders, true)) {
                throw new ConfigException($pointer . '/params/' . $param->name . ' is not in the path.');
            }
        }

        $bodyCapable = true;
        foreach ($methods as $method) {
            if (!in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
                $bodyCapable = false;
            }
        }
        foreach ($params as $param) {
            if ($param->in === 'body' && !$bodyCapable) {
                throw new ConfigException($pointer . ' mixes body parameters with a method that cannot send a body. Split that method into its own endpoint.');
            }
        }

        return new Endpoint($name, $description, $path, $methods, $auth, $params);
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function endpointParam(array $data, string $pointer, string $path): Param
    {
        self::unknown($data, ['name', 'in', 'required', 'type', 'pattern', 'minimum', 'maximum', 'max_length', 'secret', 'description'], $pointer);
        $name = self::paramName($data, $pointer);
        $type = self::string($data, 'type', $pointer, false);
        if ($type === '') {
            $type = 'string';
        }
        $in = self::string($data, 'in', $pointer, false);
        if ($in === '') {
            $in = str_contains($path, '{' . $name . '}') ? 'path' : 'query';
        }
        if (!in_array($in, ['path', 'query', 'body'], true)) {
            throw new ConfigException($pointer . '/in must be path, query, or body.');
        }
        $required = self::bool($data, 'required', $pointer, $in === 'path');
        if ($in === 'path' && !$required) {
            throw new ConfigException($pointer . ' path parameters must be required.');
        }
        $secret = self::bool($data, 'secret', $pointer, false);
        if ($secret && $in !== 'body') {
            throw new ConfigException($pointer . ' secrets are only allowed in the JSON body, not in the path or query.');
        }
        [$pattern, $regex, $minimum, $maximum, $maxLength] = self::typeRules($data, $pointer, $type, $type === 'string');
        if ($in === 'path' && $type !== 'string') {
            throw new ConfigException($pointer . ' path parameters must be strings.');
        }

        return new Param($name, $in, $required, $type, $pattern, $regex, $minimum, $maximum, $maxLength, 'caller', null, $secret, self::string($data, 'description', $pointer, false));
    }

    /**
     * @param array<string, mixed> $data
     * @return array{0: ?string, 1: ?string, 2: ?float, 3: ?float, 4: int}
     */
    private static function typeRules(array $data, string $pointer, string $type, bool $patternRequired): array
    {
        if (!in_array($type, ['string', 'integer', 'number', 'boolean'], true)) {
            throw new ConfigException($pointer . '/type must be string, integer, number, or boolean.');
        }
        $pattern = null;
        $regex = null;
        $maxLength = 0;
        if ($type === 'string') {
            $pattern = self::string($data, 'pattern', $pointer, $patternRequired);
            if ($pattern === '') {
                throw new ConfigException($pointer . '/pattern is required for string parameters.');
            }
            if (strlen($pattern) > 256 || str_contains($pattern, "\0") || str_contains($pattern, '#')) {
                throw new ConfigException($pointer . '/pattern is empty, too long, or contains #.');
            }
            $regex = '#\A(?:' . $pattern . ')\z#u';
            set_error_handler(static fn (): bool => true);
            $compiled = preg_match($regex, '') !== false || preg_last_error() === PREG_NO_ERROR;
            restore_error_handler();
            if (!$compiled || preg_last_error() === PREG_INTERNAL_ERROR) {
                throw new ConfigException($pointer . '/pattern is not a valid regular expression.');
            }
            $maxLength = self::int($data, 'max_length', $pointer, 1024, 1, 8192);
        } elseif (array_key_exists('pattern', $data) || array_key_exists('max_length', $data)) {
            throw new ConfigException($pointer . ' pattern and max_length apply only to strings.');
        }

        $minimum = self::bound($data, 'minimum', $pointer);
        $maximum = self::bound($data, 'maximum', $pointer);
        if ($type === 'boolean' && ($minimum !== null || $maximum !== null)) {
            throw new ConfigException($pointer . ' cannot set minimum or maximum on a boolean.');
        }
        if ($type === 'integer') {
            foreach (['minimum' => $minimum, 'maximum' => $maximum] as $label => $bound) {
                if ($bound !== null && ((float) (int) $bound !== $bound || abs($bound) > 1000000000)) {
                    throw new ConfigException($pointer . '/' . $label . ' is out of range.');
                }
            }
        }
        if ($minimum !== null && $maximum !== null && $minimum > $maximum) {
            throw new ConfigException($pointer . ' minimum is greater than maximum.');
        }

        return [$pattern, $regex, $minimum, $maximum, $maxLength];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function bound(array $data, string $key, string $pointer): ?float
    {
        if (!array_key_exists($key, $data) || $data[$key] === null) {
            return null;
        }
        if (is_int($data[$key])) {
            return (float) $data[$key];
        }
        if (is_float($data[$key]) && is_finite($data[$key])) {
            return $data[$key];
        }
        throw new ConfigException($pointer . '/' . $key . ' must be a number.');
    }

    /**
     * @param array<string, Grant> $grants
     */
    private static function clientGrant(array $grants, Grant $for): ?Grant
    {
        foreach ($grants as $candidate) {
            if ($candidate->grantType !== 'client_credentials') {
                continue;
            }
            $id = null;
            $secret = null;
            foreach ($candidate->params as $param) {
                if ($param->name === 'client_id' && $param->source === 'env' && $param->required) {
                    $id = $param;
                }
                if ($param->name === 'client_secret' && $param->source === 'env' && $param->required && $param->secret) {
                    $secret = $param;
                }
            }
            if ($id instanceof Param && $secret instanceof Param) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * @param array<string, Grant> $grants
     * @return array<string, Grant>
     */
    private static function linkClientGrants(array $grants): array
    {
        $linked = [];
        foreach ($grants as $name => $grant) {
            $clientName = null;
            if ($grant->useClientAuth) {
                $client = self::clientGrant($grants, $grant);
                $clientName = $client?->name;
            }
            $linked[$name] = new Grant(
                $grant->name,
                $grant->grantType,
                $grant->scope,
                $grant->clientAuth,
                $grant->useClientAuth,
                $clientName,
                $grant->params,
            );
        }

        return $linked;
    }

    private static function normalizeBaseUrl(string $url): string
    {
        if (strlen($url) > 500 || preg_match('/[\x00-\x20\x7F]/', $url) === 1) {
            throw new ConfigException('/base_url is empty or contains whitespace.');
        }
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new ConfigException('/base_url must be an absolute URL.');
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            throw new ConfigException('/base_url cannot include user info, a query, or a fragment.');
        }
        $scheme = strtolower((string) $parts['scheme']);
        $host = strtolower((string) $parts['host']);
        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new ConfigException('/base_url must use https.');
        }
        $local = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
        if ($scheme !== 'https' && !$local) {
            throw new ConfigException('/base_url must use https. http is allowed only for localhost.');
        }
        if (!$local && !self::isPublicHost($host)) {
            throw new ConfigException('/base_url host is not a DNS name or IPv4 address.');
        }
        if (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535)) {
            throw new ConfigException('/base_url port is invalid.');
        }
        $path = $parts['path'] ?? '';
        if ($path === '/') {
            $path = '';
        }
        if ($path !== '') {
            self::absolutePath($path, '/base_url');
        }
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';

        return $scheme . '://' . self::bracketHost($host) . $port . $path;
    }

    private static function isPublicHost(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return true;
        }

        return preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z/i', $host) === 1;
    }

    private static function absolutePath(string $path, string $pointer): string
    {
        if ($path === '' || $path[0] !== '/' || str_contains($path, '\\') || str_contains($path, '?') || str_contains($path, '#') || str_contains($path, '//') || str_contains($path, '..')) {
            throw new ConfigException($pointer . ' must be an absolute path without .., a query, or a fragment.');
        }
        if (preg_match('/[\x00-\x20\x7F]/', $path) === 1) {
            throw new ConfigException($pointer . ' contains whitespace or control characters.');
        }
        if (strlen($path) > 500) {
            throw new ConfigException($pointer . ' is too long.');
        }

        return $path;
    }

    private static function bracketHost(string $host): string
    {
        if (str_contains($host, ':')) {
            return '[' . $host . ']';
        }

        return $host;
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function paramName(array $data, string $pointer): string
    {
        $name = self::string($data, 'name', $pointer, true);
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/', $name) !== 1 || strlen($name) > 64) {
            throw new ConfigException($pointer . '/name must be a short identifier.');
        }

        return $name;
    }

    /**
     * @param array<string, mixed> $data
     * @param list<string> $allowed
     */
    private static function unknown(array $data, array $allowed, string $pointer): void
    {
        foreach ($data as $key => $_value) {
            if (!is_string($key) || !in_array($key, $allowed, true)) {
                throw new ConfigException(($pointer === '' ? '' : $pointer) . ' contains an unknown field "' . (is_string($key) ? $key : 'invalid') . '".');
            }
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function string(array $data, string $key, string $pointer, bool $required): string
    {
        if (!array_key_exists($key, $data) || $data[$key] === null || $data[$key] === '') {
            if ($required) {
                throw new ConfigException(($pointer === '' ? '' : $pointer) . '/' . $key . ' is required.');
            }

            return '';
        }
        if (!is_string($data[$key])) {
            throw new ConfigException(($pointer === '' ? '' : $pointer) . '/' . $key . ' must be a string.');
        }

        return $data[$key];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function bool(array $data, string $key, string $pointer, bool $default): bool
    {
        if (!array_key_exists($key, $data)) {
            return $default;
        }
        if (!is_bool($data[$key])) {
            throw new ConfigException($pointer . '/' . $key . ' must be a boolean.');
        }

        return $data[$key];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function int(array $data, string $key, string $pointer, int $default, int $min, int $max): int
    {
        if (!array_key_exists($key, $data) || $data[$key] === null) {
            return $default;
        }
        if (!is_int($data[$key])) {
            throw new ConfigException(($pointer === '' ? '' : $pointer) . '/' . $key . ' must be an integer.');
        }
        if ($data[$key] < $min || $data[$key] > $max) {
            throw new ConfigException(($pointer === '' ? '' : $pointer) . '/' . $key . ' must be between ' . $min . ' and ' . $max . '.');
        }

        return $data[$key];
    }
}
