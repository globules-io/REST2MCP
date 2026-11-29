<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class StdioFront
{
    private ?string $sessionId = null;

    public function __construct(
        private McpServer $server,
        private Vault $vault,
        private string $processHash,
    ) {
    }

    public function run(): void
    {
        register_shutdown_function(function (): void {
            if ($this->sessionId !== null) {
                $this->vault->deleteSession($this->sessionId);
            }
        });
        while (true) {
            $line = fgets(STDIN);
            if ($line === false) {
                break;
            }
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (strlen($line) > 1048576) {
                $this->write(RpcResponse::json(400, [
                    'jsonrpc' => '2.0',
                    'error' => ['code' => -32600, 'message' => 'Request body is too large.'],
                ]));
                continue;
            }
            try {
                $message = Json::decodeObject($line);
            } catch (SafeException $error) {
                $this->write(RpcResponse::json(400, [
                    'jsonrpc' => '2.0',
                    'error' => ['code' => -32700, 'message' => $error->getMessage()],
                ]));
                continue;
            }
            $response = $this->server->dispatch($message, new CallContext(
                null,
                null,
                null,
                $this->sessionId,
                $this->processHash,
                true,
            ));
            if (isset($response->headers['Mcp-Session-Id'])) {
                $this->sessionId = $response->headers['Mcp-Session-Id'];
            }
            if ($response->body !== '') {
                $this->write($response);
            }
        }
    }

    private function write(RpcResponse $response): void
    {
        fwrite(STDOUT, $response->body);
        fwrite(STDOUT, "\n");
        fflush(STDOUT);
    }
}
