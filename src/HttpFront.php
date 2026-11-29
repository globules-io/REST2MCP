<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class HttpFront
{
    public function __construct(
        private McpServer $server,
        private Gateway $gateway,
        private OriginGuard $origins,
        private Vault $vault,
    ) {
    }

    /**
     * @param array<string, string> $headers
     */
    public function handle(string $method, array $headers, string $body): RpcResponse
    {
        $method = strtoupper($method);
        $headers = $this->lowercase($headers);
        $origin = $this->origins->check($headers['origin'] ?? null);
        if (!$origin['ok']) {
            return $this->finish($this->problem(403, 'Origin is not allowed.'), null);
        }
        $reflect = $origin['reflect'];

        if ($method === 'OPTIONS') {
            return $this->finish(new RpcResponse(204, '', [
                'Allow' => 'POST, DELETE, OPTIONS',
                'Access-Control-Allow-Methods' => 'POST, DELETE, OPTIONS',
                'Access-Control-Allow-Headers' => 'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name',
                'Access-Control-Max-Age' => '600',
            ]), $reflect);
        }
        if ($method === 'GET') {
            return $this->finish($this->problem(405, 'This MCP endpoint accepts POST.', ['Allow' => 'POST, DELETE, OPTIONS']), $reflect);
        }

        try {
            $bearerHash = $this->gateway->authorize($headers['authorization'] ?? null, $this->vault);
        } catch (SafeException) {
            return $this->finish($this->problem(401, 'Authentication required.', [
                'WWW-Authenticate' => 'Bearer realm="rest2mcp"',
            ]), $reflect);
        }

        if ($method === 'DELETE') {
            return $this->finish($this->deleteSession($headers, $bearerHash), $reflect);
        }
        if ($method !== 'POST') {
            return $this->finish($this->problem(405, 'This MCP endpoint accepts POST.', ['Allow' => 'POST, DELETE, OPTIONS']), $reflect);
        }
        if (strlen($body) > 1048576) {
            return $this->finish($this->problem(413, 'Request body is too large.'), $reflect);
        }
        $type = strtolower(trim($headers['content-type'] ?? ''));
        if (preg_match('/\Aapplication\/json(?:\s*;\s*charset=utf-?8)?\z/', $type) !== 1) {
            return $this->finish($this->problem(415, 'Content-Type must be application/json.'), $reflect);
        }
        $accept = strtolower($headers['accept'] ?? '');
        if ($accept !== '') {
            $json = str_contains($accept, 'application/json') || str_contains($accept, '*/*');
            $sse = str_contains($accept, 'text/event-stream');
            if (!$json && !$sse) {
                return $this->finish($this->problem(406, 'Accept must include application/json or text/event-stream.'), $reflect);
            }
        } else {
            $json = true;
            $sse = false;
        }

        $sessionId = $headers['mcp-session-id'] ?? null;
        if ($sessionId !== null && preg_match('/\A[\x21-\x7E]{1,128}\z/', $sessionId) !== 1) {
            return $this->finish($this->problem(400, 'Mcp-Session-Id is invalid.'), $reflect);
        }

        try {
            $message = Json::decodeObject($body);
        } catch (SafeException $error) {
            return $this->finish($this->problem(400, $error->getMessage(), [], -32700), $reflect);
        }

        $context = new CallContext(
            isset($headers['mcp-protocol-version']) ? trim($headers['mcp-protocol-version']) : null,
            isset($headers['mcp-method']) ? trim($headers['mcp-method']) : null,
            isset($headers['mcp-name']) ? trim($headers['mcp-name']) : null,
            $sessionId,
            $bearerHash,
            false,
        );
        $response = $this->server->dispatch($message, $context);
        if ($sse && !$json && $response->body !== '') {
            $response = new RpcResponse(200, $this->sse($response->body), [
                'Content-Type' => 'text/event-stream',
                'Cache-Control' => 'no-store',
                'X-Accel-Buffering' => 'no',
            ] + $response->headers);
        }

        return $this->finish($response, $reflect);
    }

    /**
     * @param array<string, string> $headers
     */
    private function deleteSession(array $headers, string $bearerHash): RpcResponse
    {
        if (($headers['mcp-protocol-version'] ?? '') === McpServer::MODERN) {
            return $this->problem(405, 'This protocol has no sessions.', ['Allow' => 'POST, OPTIONS']);
        }
        $sessionId = $headers['mcp-session-id'] ?? null;
        if ($sessionId === null || preg_match('/\A[a-f0-9]{64}\z/', $sessionId) !== 1) {
            return $this->problem(400, 'Mcp-Session-Id is required.');
        }
        $session = $this->vault->readSession($sessionId, 86400 * 8);
        if (!$session instanceof SessionRecord || !hash_equals($session->bearerHash, $bearerHash)) {
            return $this->problem(404, 'Session was not found.');
        }
        $this->vault->deleteSession($sessionId);

        return new RpcResponse(204, '');
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function lowercase(array $headers): array
    {
        $out = [];
        foreach ($headers as $name => $value) {
            if (!is_string($name) || !is_string($value)) {
                continue;
            }
            if (preg_match('/[\r\n\0]/', $value) === 1) {
                continue;
            }
            $out[strtolower($name)] = trim($value);
        }

        return $out;
    }

    /**
     * @param array<string, string> $headers
     */
    private function problem(int $status, string $message, array $headers = [], int $code = -32600): RpcResponse
    {
        return RpcResponse::json($status, [
            'jsonrpc' => '2.0',
            'error' => ['code' => $code, 'message' => $message],
        ], $headers);
    }

    private function sse(string $json): string
    {
        $lines = explode("\n", str_replace("\r", '', $json));
        $body = "event: message\n";
        foreach ($lines as $line) {
            $body .= 'data: ' . $line . "\n";
        }

        return $body . "\n";
    }

    private function finish(RpcResponse $response, ?string $origin): RpcResponse
    {
        $headers = $response->headers + [
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'no-referrer',
            'Content-Security-Policy' => "default-src 'none'",
            'X-Frame-Options' => 'DENY',
        ];
        if (!isset($headers['Cache-Control'])) {
            $headers['Cache-Control'] = 'no-store';
        }
        if ($origin !== null) {
            $headers['Access-Control-Allow-Origin'] = $origin;
            $headers['Vary'] = 'Origin';
            $headers['Access-Control-Expose-Headers'] = 'Mcp-Session-Id, WWW-Authenticate';
        }

        return new RpcResponse($response->status, $response->body, $headers);
    }
}
