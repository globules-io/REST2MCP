<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class App
{
    public static function root(): string
    {
        return dirname(__DIR__);
    }

    public static function sendHttp(): void
    {
        ini_set('display_errors', '0');
        date_default_timezone_set('UTC');
        Env::load(self::root() . DIRECTORY_SEPARATOR . '.env');
        try {
            $front = self::httpFront();
        } catch (\Throwable $error) {
            error_log('[rest2mcp] ' . $error::class);
            self::emit(RpcResponse::json(500, [
                'jsonrpc' => '2.0',
                'error' => ['code' => -32603, 'message' => 'Server is not configured.'],
            ]));
            return;
        }

        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $length = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
        if ($length > 1048576) {
            self::emit(RpcResponse::json(413, [
                'jsonrpc' => '2.0',
                'error' => ['code' => -32600, 'message' => 'Request body is too large.'],
            ]));
            return;
        }
        $body = '';
        if ($method === 'POST') {
            $raw = file_get_contents('php://input');
            $body = is_string($raw) ? $raw : '';
            if (strlen($body) > 1048576) {
                self::emit(RpcResponse::json(413, [
                    'jsonrpc' => '2.0',
                    'error' => ['code' => -32600, 'message' => 'Request body is too large.'],
                ]));
                return;
            }
        }
        try {
            $response = $front->handle($method, self::headers(), $body);
        } catch (\Throwable $error) {
            error_log('[rest2mcp] ' . $error::class);
            $response = RpcResponse::json(500, [
                'jsonrpc' => '2.0',
                'error' => ['code' => -32603, 'message' => 'Internal error.'],
            ]);
        }
        self::emit($response);
    }

    public static function runStdio(): void
    {
        ini_set('display_errors', '0');
        date_default_timezone_set('UTC');
        Env::load(self::root() . DIRECTORY_SEPARATOR . '.env');
        $vault = self::vault();
        $front = new StdioFront(self::server($vault), $vault, $vault->hash('stdio:' . bin2hex(random_bytes(16))));
        $front->run();
    }

    public static function httpFront(?Vault $vault = null, ?HttpClient $http = null, ?Clock $clock = null, ?string $configPath = null): HttpFront
    {
        $vault ??= self::vault($clock);
        $server = self::server($vault, $http, $clock, $configPath);

        return new HttpFront($server, Gateway::fromEnv(), OriginGuard::fromEnv(), $vault);
    }

    public static function server(?Vault $vault = null, ?HttpClient $http = null, ?Clock $clock = null, ?string $configPath = null): McpServer
    {
        $clock ??= new SystemClock();
        $vault ??= self::vault($clock);

        return new McpServer(
            $configPath ?? self::configPath(),
            $http ?? new CurlHttpClient(),
            $vault,
            $clock,
            new Redactor(),
            Env::getInt('MCP_RATE_LIMIT', 60, 1, 1000),
            Env::getInt('MCP_AUTH_RATE_LIMIT', 10, 1, 100),
            Env::getInt('MCP_SESSION_TTL', 43200, 60, 604800),
        );
    }

    public static function vault(?Clock $clock = null): Vault
    {
        return new Vault(self::root() . DIRECTORY_SEPARATOR . 'var', $clock ?? new SystemClock());
    }

    public static function configPath(): string
    {
        $configured = Env::get('REST2MCP_CONFIG');
        if ($configured === null) {
            return self::root() . DIRECTORY_SEPARATOR . 'api.json';
        }
        if (str_contains($configured, "\0") || preg_match('#\A[a-z][a-z0-9+.-]*://#i', $configured) === 1) {
            throw new SafeException('REST2MCP_CONFIG is invalid.');
        }

        return $configured;
    }

    /**
     * @return array<string, string>
     */
    public static function headers(): array
    {
        $headers = [];
        if (function_exists('getallheaders')) {
            $found = getallheaders();
            if (is_array($found)) {
                foreach ($found as $name => $value) {
                    if (is_string($name) && is_string($value)) {
                        $headers[$name] = $value;
                    }
                }
            }
        }
        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_string($value) || !str_starts_with($key, 'HTTP_')) {
                continue;
            }
            $name = str_replace('_', '-', substr($key, 5));
            $headers[$name] = $value;
        }
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key) {
            if (!isset($headers['Authorization']) && isset($_SERVER[$key]) && is_string($_SERVER[$key])) {
                $headers['Authorization'] = $_SERVER[$key];
            }
        }
        if (isset($_SERVER['CONTENT_TYPE']) && is_string($_SERVER['CONTENT_TYPE'])) {
            $headers['Content-Type'] = $_SERVER['CONTENT_TYPE'];
        }
        if (isset($_SERVER['CONTENT_LENGTH']) && is_string($_SERVER['CONTENT_LENGTH'])) {
            $headers['Content-Length'] = $_SERVER['CONTENT_LENGTH'];
        }

        return $headers;
    }

    private static function emit(RpcResponse $response): void
    {
        http_response_code($response->status);
        header_remove('X-Powered-By');
        foreach ($response->headers as $name => $value) {
            header($name . ': ' . $value, true);
        }
        echo $response->body;
    }
}
