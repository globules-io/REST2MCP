<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class ProtocolException extends \RuntimeException
{
    public function __construct(
        public int $httpStatus,
        public int $rpcCode,
        string $message,
        public ?array $data = null,
    ) {
        parent::__construct($message);
    }
}

final class CallContext
{
    public function __construct(
        public ?string $headerProtocol,
        public ?string $headerMethod,
        public ?string $headerName,
        public ?string $sessionId,
        public string $bearerHash,
        public bool $stdio,
    ) {
    }
}

final class RpcResponse
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public int $status,
        public string $body,
        public array $headers = [],
    ) {
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     */
    public static function json(int $status, array $payload, array $headers = []): self
    {
        return new self($status, Json::encode($payload), $headers + ['Content-Type' => 'application/json; charset=utf-8']);
    }

    /**
     * @param array<string, string> $headers
     */
    public static function empty(int $status, array $headers = []): self
    {
        return new self($status, '', $headers);
    }
}

final class McpServer
{
    public const VERSION = '1.0.0';
    public const MODERN = '2026-07-28';
    /** @var list<string> */
    public const PROTOCOLS = ['2025-03-26', '2025-06-18', '2025-11-25', self::MODERN];

    public function __construct(
        private string $configPath,
        private HttpClient $http,
        private Vault $vault,
        private Clock $clock,
        private Redactor $redactor,
        private int $rateLimit,
        private int $authRateLimit,
        private int $sessionTtl,
    ) {
    }

    /**
     * @param array<string, mixed> $message
     */
    public function dispatch(array $message, CallContext $context): RpcResponse
    {
        try {
            if (($message['jsonrpc'] ?? null) !== '2.0' || !is_string($message['method'] ?? null) || $message['method'] === '') {
                return $this->error(400, null, -32600, 'Invalid Request.');
            }
            $method = $message['method'];
            $notification = !array_key_exists('id', $message);
            $id = $message['id'] ?? null;
            if (!$notification && !is_string($id) && !is_int($id)) {
                return $this->error(400, null, -32600, 'Invalid Request.');
            }
            $params = $message['params'] ?? [];
            if (!is_array($params) || (array_is_list($params) && $params !== [])) {
                return $this->error(400, $notification ? null : $id, -32600, 'Invalid Request.');
            }

            $protocol = $this->resolveProtocol($method, $params, $context, $notification ? null : $id);
            if ($protocol !== self::MODERN && $method !== 'initialize' && $context->headerProtocol === null && $context->sessionId !== null) {
                $existing = $this->vault->readSession($context->sessionId, $this->sessionTtl);
                if ($existing instanceof SessionRecord && hash_equals($existing->bearerHash, $context->bearerHash)) {
                    $protocol = $existing->protocol;
                }
            }
            $modern = $protocol === self::MODERN;
            if ($modern && !$context->stdio) {
                $this->requireModernHeaders($method, $params, $context);
            }

            if ($notification) {
                return $this->notify($method, $protocol, $context);
            }

            return match ($method) {
                'initialize' => $this->initialize($id, $params, $protocol, $context),
                'server/discover' => $this->discover($id),
                'ping', 'logging/setLevel' => $this->ping($id, $protocol, $context),
                'tools/list' => $this->toolsList($id, $protocol, $context),
                'tools/call' => $this->toolsCall($id, $params, $protocol, $context),
                default => $this->error($modern ? 404 : 200, $id, -32601, 'Method not found.'),
            };
        } catch (ProtocolException $error) {
            $id = (isset($message['id']) && (is_string($message['id']) || is_int($message['id']))) ? $message['id'] : null;

            return $this->error($error->httpStatus, $id, $error->rpcCode, $error->getMessage(), $error->data);
        } catch (ConfigException $error) {
            $id = (isset($message['id']) && (is_string($message['id']) || is_int($message['id']))) ? $message['id'] : null;

            return $this->error(500, $id, -32603, $error->getMessage());
        } catch (SafeException $error) {
            $id = (isset($message['id']) && (is_string($message['id']) || is_int($message['id']))) ? $message['id'] : null;

            return $this->error(400, $id, -32600, $error->getMessage());
        } catch (\Throwable $error) {
            error_log('[rest2mcp] ' . $error::class . ': ' . $this->redactor->redact($error->getMessage()));
            $id = (isset($message['id']) && (is_string($message['id']) || is_int($message['id']))) ? $message['id'] : null;

            return $this->error(500, $id, -32603, 'Internal error.');
        }
    }

    /**
     * @param array<string, mixed> $params
     */
    private function resolveProtocol(string $method, array $params, CallContext $context, mixed $id): string
    {
        $meta = $params['_meta'] ?? [];
        $metaVersion = is_array($meta) && is_string($meta['io.modelcontextprotocol/protocolVersion'] ?? null)
            ? $meta['io.modelcontextprotocol/protocolVersion']
            : null;
        $initVersion = $method === 'initialize' && is_string($params['protocolVersion'] ?? null)
            ? $params['protocolVersion']
            : null;
        if ($context->headerProtocol !== null && $metaVersion !== null && $context->headerProtocol !== $metaVersion) {
            throw new ProtocolException(400, -32020, 'MCP-Protocol-Version does not match the request body.');
        }
        $requested = $context->headerProtocol ?? $metaVersion ?? $initVersion ?? '2025-03-26';
        if (!in_array($requested, self::PROTOCOLS, true)) {
            if ($method === 'initialize') {
                return '2025-11-25';
            }
            throw new ProtocolException(400, -32022, 'Unsupported protocol version.', [
                'supported' => self::PROTOCOLS,
                'requested' => $requested,
            ]);
        }
        unset($id);

        return $requested;
    }

    /**
     * @param array<string, mixed> $params
     */
    private function requireModernHeaders(string $method, array $params, CallContext $context): void
    {
        if ($context->headerProtocol === null) {
            throw new ProtocolException(400, -32020, 'MCP-Protocol-Version header is required.');
        }
        if ($context->headerMethod === null || $context->headerMethod !== $method) {
            throw new ProtocolException(400, -32020, 'Mcp-Method does not match the request body.');
        }
        if ($method === 'tools/call') {
            $name = $params['name'] ?? null;
            $headerName = $context->headerName === null ? null : $this->decodeHeaderValue($context->headerName);
            if (!is_string($name) || $headerName === null || $headerName !== $name) {
                throw new ProtocolException(400, -32020, 'Mcp-Name does not match the request body.');
            }
        }
    }

    private function decodeHeaderValue(string $value): string
    {
        if (str_starts_with($value, '=?base64?') && str_ends_with($value, '?=')) {
            $decoded = base64_decode(substr($value, 9, -2), true);
            if (!is_string($decoded)) {
                throw new ProtocolException(400, -32020, 'Mcp-Name is not valid base64.');
            }

            return $decoded;
        }
        if (preg_match('/[^\x20-\x7E]/', $value) === 1) {
            throw new ProtocolException(400, -32020, 'Mcp-Name contains an invalid character.');
        }

        return $value;
    }

    private function notify(string $method, string $protocol, CallContext $context): RpcResponse
    {
        if ($protocol === self::MODERN) {
            return RpcResponse::empty(202);
        }
        if ($method === 'notifications/initialized' || $method === 'notifications/cancelled') {
            if ($method === 'notifications/initialized') {
                $session = $this->session($context, $protocol);
                $session->initialized = true;
                $this->vault->writeSession($session);
            }

            return RpcResponse::empty(202);
        }

        return RpcResponse::empty(202);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function initialize(mixed $id, array $params, string $protocol, CallContext $context): RpcResponse
    {
        $config = $this->config();
        if ($protocol === self::MODERN) {
            return $this->ok($id, $this->initializeResult($config, $protocol), true);
        }
        $session = $this->vault->createSession($protocol, $context->bearerHash, $this->sessionTtl);

        return $this->ok($id, $this->initializeResult($config, $protocol), false, ['Mcp-Session-Id' => $session->id]);
    }

    /**
     * @return array<string, mixed>
     */
    private function initializeResult(Config $config, string $protocol): array
    {
        return [
            'protocolVersion' => $protocol,
            'capabilities' => [
                'tools' => ['listChanged' => false],
            ],
            'serverInfo' => [
                'name' => $config->name,
                'title' => $config->name,
                'version' => self::VERSION,
            ],
            'instructions' => $config->instructions(),
        ];
    }

    private function discover(mixed $id): RpcResponse
    {
        $config = $this->config();

        return $this->ok($id, [
            'resultType' => 'complete',
            'supportedVersions' => self::PROTOCOLS,
            'capabilities' => [
                'tools' => new \stdClass(),
            ],
            '_meta' => [
                'io.modelcontextprotocol/serverInfo' => [
                    'name' => $config->name,
                    'version' => self::VERSION,
                ],
            ],
            'instructions' => $config->instructions(),
            'ttlMs' => 60000,
            'cacheScope' => 'public',
        ], true);
    }

    private function ping(mixed $id, string $protocol, CallContext $context): RpcResponse
    {
        if ($protocol !== self::MODERN) {
            $this->session($context, $protocol);
        }

        return $this->ok($id, new \stdClass(), $protocol === self::MODERN);
    }

    private function toolsList(mixed $id, string $protocol, CallContext $context): RpcResponse
    {
        $config = $this->config();
        if ($protocol !== self::MODERN) {
            $this->session($context, $protocol);
        }

        return $this->ok($id, ['tools' => $this->tools($config)], $protocol === self::MODERN);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function toolsCall(mixed $id, array $params, string $protocol, CallContext $context): RpcResponse
    {
        $name = $params['name'] ?? null;
        if (!is_string($name) || $name === '') {
            return $this->error($protocol === self::MODERN ? 400 : 200, $id, -32602, 'Tool name is required.');
        }
        $arguments = $params['arguments'] ?? [];
        if (!is_array($arguments) || (array_is_list($arguments) && $arguments !== [])) {
            return $this->tool($id, 'Tool arguments must be an object.', null, true);
        }

        $config = $this->config();
        $store = $this->store($protocol, $context);
        try {
            if ($name === 'oauth_authenticate' || $name === 'oauth_status' || $name === 'oauth_logout') {
                $result = $this->oauth($name, $arguments, $config, $store);
            } else {
                if (!$store->allow('call', $this->rateLimit, 60, $this->clock->now())) {
                    return $this->tool($id, 'Rate limit exceeded. Try again later.', null, true);
                }
                $result = $this->endpointCall($name, $arguments, $config, $store);
            }
            $this->persist($protocol, $context, $store);
        } catch (SafeException $error) {
            $this->persist($protocol, $context, $store);

            return $this->tool($id, $error->getMessage(), null, true);
        }

        $error = ($result['status'] ?? 200) >= 400;
        $text = Json::encode($result);
        if (strlen($text) > 100000) {
            $text = substr($text, 0, 100000);
            $result['truncated'] = true;
        }

        return $this->tool($id, $text, $result, $error);
    }

    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    private function oauth(string $name, array $arguments, Config $config, SessionRecord $store): array
    {
        if ($config->grants === []) {
            throw new SafeException('OAuth is not configured.');
        }
        $upstream = $this->upstream();
        if ($name === 'oauth_status') {
            $this->rejectUnknown($arguments, []);

            return $upstream->status($config, $store);
        }
        if ($name === 'oauth_logout') {
            $this->rejectUnknown($arguments, ['grant' => true]);
            $grant = $arguments['grant'] ?? null;
            if ($grant !== null && !is_string($grant)) {
                throw new SafeException('Parameter grant must be a string.');
            }
            $upstream->logout($config, $store, $grant);

            return ['logged_out' => $grant ?? 'all'];
        }

        if (!$store->allow('auth', $this->authRateLimit, 600, $this->clock->now())) {
            throw new SafeException('Too many authentication attempts. Try again later.');
        }
        $grantName = $arguments['grant'] ?? null;
        if (!is_string($grantName) || !isset($config->grants[$grantName])) {
            throw new SafeException('Parameter grant must name a configured grant.');
        }
        $grant = $config->grant($grantName);
        $allowed = [];
        if (!$grant->isAutomatic()) {
            foreach ($grant->params as $param) {
                if ($param->source === 'caller') {
                    $allowed[$param->name] = true;
                }
            }
        }
        $this->rejectUnknown($arguments, $allowed + ['grant' => true]);

        return $upstream->authenticate($config, $grant, $store, $arguments);
    }

    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    private function endpointCall(string $name, array $arguments, Config $config, SessionRecord $store): array
    {
        foreach ($config->endpoints as $endpoint) {
            foreach ($endpoint->methods as $method) {
                if ($endpoint->toolName($method) !== $name) {
                    continue;
                }

                return $this->upstream()->call($config, $endpoint, $method, $store, $arguments);
            }
        }
        throw new SafeException('Unknown tool "' . $name . '".');
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function tools(Config $config): array
    {
        $tools = [];
        if ($config->grants !== []) {
            $tools[] = $this->authenticateTool($config);
            $tools[] = [
                'name' => 'oauth_status',
                'title' => 'OAuth status',
                'description' => 'Show which OAuth grants have a token stored for this client. Tokens are not returned.',
                'inputSchema' => $this->objectSchema([]),
                'annotations' => [
                    'title' => 'OAuth status',
                    'readOnlyHint' => true,
                    'destructiveHint' => false,
                    'idempotentHint' => true,
                    'openWorldHint' => false,
                ],
            ];
            $grantNames = array_keys($config->grants);
            $tools[] = [
                'name' => 'oauth_logout',
                'title' => 'OAuth logout',
                'description' => 'Delete stored OAuth tokens for this client. Omit grant to delete every stored token.',
                'inputSchema' => $this->objectSchema([
                    'grant' => [
                        'type' => 'string',
                        'enum' => $grantNames,
                        'description' => 'Grant to drop. Omit to drop every stored token.',
                    ],
                ]),
                'annotations' => [
                    'title' => 'OAuth logout',
                    'readOnlyHint' => false,
                    'destructiveHint' => false,
                    'idempotentHint' => true,
                    'openWorldHint' => false,
                ],
            ];
        }
        foreach ($config->endpoints as $endpoint) {
            foreach ($endpoint->methods as $method) {
                $tools[] = $this->endpointTool($config, $endpoint, $method);
            }
        }

        return $tools;
    }

    /**
     * @return array<string, mixed>
     */
    private function authenticateTool(Config $config): array
    {
        $properties = [
            'grant' => [
                'type' => 'string',
                'enum' => array_keys($config->grants),
                'description' => 'Which configured grant to exchange.',
            ],
        ];
        $notes = [];
        foreach ($config->grants as $grant) {
            if ($grant->isAutomatic()) {
                $notes[] = 'Grant "' . $grant->name . '" uses credentials configured on the server.';
                continue;
            }
            $names = [];
            foreach ($grant->params as $param) {
                if ($param->source !== 'caller') {
                    continue;
                }
                $properties[$param->name] = $param->schema();
                $names[] = $param->name;
            }
            $notes[] = 'Grant "' . $grant->name . '" requires ' . implode(', ', $names) . '.';
        }
        $properties['grant']['description'] .= ' ' . implode(' ', $notes);

        return [
            'name' => 'oauth_authenticate',
            'title' => 'Authenticate',
            'description' => 'Exchange credentials for an OAuth token and store it on this server. The access token is not returned. ' . implode(' ', $notes),
            'inputSchema' => $this->objectSchema($properties, ['grant']),
            'annotations' => [
                'title' => 'Authenticate',
                'readOnlyHint' => false,
                'destructiveHint' => false,
                'idempotentHint' => true,
                'openWorldHint' => true,
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function endpointTool(Config $config, Endpoint $endpoint, string $method): array
    {
        $properties = [];
        $required = [];
        foreach ($endpoint->params as $param) {
            if ($param->in === 'body' && !in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
                continue;
            }
            $properties[$param->name] = $param->schema();
            if ($param->required) {
                $required[] = $param->name;
            }
        }
        $auth = 'No OAuth token is sent.';
        if ($endpoint->auth !== 'none' && isset($config->grants[$endpoint->auth])) {
            $grant = $config->grants[$endpoint->auth];
            $auth = $grant->isAutomatic()
                ? 'Uses the server-side "' . $grant->name . '" grant.'
                : 'Requires the "' . $grant->name . '" grant. Call oauth_authenticate first.';
        }
        $title = $method . ' ' . $endpoint->name;
        $read = in_array($method, ['GET', 'HEAD'], true);

        return [
            'name' => $endpoint->toolName($method),
            'title' => $title,
            'description' => $method . ' ' . $endpoint->path . '. ' . $endpoint->description . ' ' . $auth,
            'inputSchema' => $this->objectSchema($properties, $required),
            'outputSchema' => [
                'type' => 'object',
                'properties' => [
                    'status' => ['type' => 'integer'],
                    'body' => ['description' => 'Decoded JSON response body, or a string when the response is not JSON.'],
                    'truncated' => ['type' => 'boolean'],
                ],
                'required' => ['status'],
            ],
            'annotations' => [
                'title' => $title,
                'readOnlyHint' => $read,
                'destructiveHint' => in_array($method, ['DELETE', 'PUT'], true),
                'idempotentHint' => in_array($method, ['GET', 'HEAD', 'PUT', 'DELETE'], true),
                'openWorldHint' => true,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $properties
     * @param list<string> $required
     * @return array<string, mixed>
     */
    private function objectSchema(array $properties, array $required = []): array
    {
        $schema = [
            'type' => 'object',
            'properties' => $properties === [] ? new \stdClass() : $properties,
            'additionalProperties' => false,
        ];
        if ($required !== []) {
            $schema['required'] = $required;
        }

        return $schema;
    }

    /**
     * @param array<string, mixed> $arguments
     * @param array<string, true> $allowed
     */
    private function rejectUnknown(array $arguments, array $allowed): void
    {
        foreach ($arguments as $key => $_value) {
            if (!is_string($key) || !isset($allowed[$key])) {
                throw new SafeException('Unknown parameter ' . (is_string($key) ? $key : 'invalid') . '.');
            }
        }
    }

    private function store(string $protocol, CallContext $context): SessionRecord
    {
        if ($protocol === self::MODERN) {
            return $this->vault->readSubject($context->bearerHash);
        }

        return $this->session($context, $protocol);
    }

    private function persist(string $protocol, CallContext $context, SessionRecord $store): void
    {
        if ($protocol === self::MODERN) {
            $this->vault->writeSubject($store);
            return;
        }
        if ($store->id === $context->sessionId) {
            $this->vault->writeSession($store);
        }
    }

    private function session(CallContext $context, string $protocol): SessionRecord
    {
        if ($context->sessionId === null) {
            throw new ProtocolException($context->stdio ? 200 : 400, -32600, 'Mcp-Session-Id header is required.');
        }
        $session = $this->vault->readSession($context->sessionId, $this->sessionTtl);
        if (!$session instanceof SessionRecord || !hash_equals($session->bearerHash, $context->bearerHash)) {
            throw new ProtocolException($context->stdio ? 200 : 404, -32600, 'Session was not found.');
        }
        if ($context->headerProtocol !== null && $context->headerProtocol !== $session->protocol) {
            throw new ProtocolException(400, -32020, 'MCP-Protocol-Version does not match the session.');
        }

        return $session;
    }

    private function config(): Config
    {
        return Config::load($this->configPath);
    }

    private function upstream(): Upstream
    {
        return new Upstream($this->http, $this->vault, $this->clock, $this->redactor);
    }

    /**
     * @param array<string, string> $headers
     */
    private function ok(mixed $id, mixed $result, bool $modern, array $headers = []): RpcResponse
    {
        unset($modern);

        return RpcResponse::json(200, [
            'jsonrpc' => '2.0',
            'id' => $id,
            'result' => $result,
        ], $headers);
    }

    /**
     * @param array<string, mixed>|null $data
     * @param array<string, string> $headers
     */
    private function error(int $status, mixed $id, int $code, string $message, ?array $data = null, array $headers = []): RpcResponse
    {
        $error = ['code' => $code, 'message' => $message];
        if ($data !== null) {
            $error['data'] = $data;
        }
        $payload = ['jsonrpc' => '2.0', 'error' => $error];
        if ($id !== null) {
            $payload['id'] = $id;
        }

        return RpcResponse::json($status, $payload, $headers);
    }

    /**
     * @param array<string, mixed>|null $structured
     */
    private function tool(mixed $id, string $text, ?array $structured, bool $isError): RpcResponse
    {
        $result = [
            'content' => [[
                'type' => 'text',
                'text' => $text,
            ]],
            'isError' => $isError,
        ];
        if ($structured !== null) {
            $result['structuredContent'] = $structured;
        }

        return $this->ok($id, $result, false);
    }
}
