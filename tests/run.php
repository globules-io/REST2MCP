<?php

declare(strict_types=1);

require dirname(__DIR__) . '/src/autoload.php';

use Rest2Mcp\CallContext;
use Rest2Mcp\Clock;
use Rest2Mcp\Config;
use Rest2Mcp\ConfigException;
use Rest2Mcp\CurlHttpClient;
use Rest2Mcp\Env;
use Rest2Mcp\Gateway;
use Rest2Mcp\HttpClient;
use Rest2Mcp\HttpFront;
use Rest2Mcp\HttpResult;
use Rest2Mcp\ManualClock;
use Rest2Mcp\McpServer;
use Rest2Mcp\OriginGuard;
use Rest2Mcp\Redactor;
use Rest2Mcp\Vault;

final class FakeHttp implements HttpClient
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: ?string}> */
    public array $calls = [];

    /** @var list<HttpResult> */
    public array $queue = [];

    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutSeconds, int $maxBytes): HttpResult
    {
        unset($timeoutSeconds, $maxBytes);
        $this->calls[] = [
            'method' => $method,
            'url' => $url,
            'headers' => $headers,
            'body' => $body,
        ];
        if ($this->queue === []) {
            throw new RuntimeException('No fake HTTP response was queued.');
        }

        return array_shift($this->queue);
    }
}

final class Test
{
    public static int $failed = 0;
    public static int $passed = 0;

    public static function run(string $name, callable $fn): void
    {
        try {
            $fn();
            self::$passed++;
            fwrite(STDOUT, "PASS {$name}\n");
        } catch (Throwable $error) {
            self::$failed++;
            fwrite(STDOUT, "FAIL {$name}\n{$error->getMessage()}\n{$error->getFile()}:{$error->getLine()}\n");
        }
    }
}

function expect(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException($message . "\nexpected: " . var_export($expected, true) . "\nactual: " . var_export($actual, true));
    }
}

function tempDir(): string
{
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rest2mcp-' . bin2hex(random_bytes(4));
    if (!mkdir($dir) && !is_dir($dir)) {
        throw new RuntimeException('Could not create a temp directory.');
    }

    return $dir;
}

function removeDir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $path = $dir . DIRECTORY_SEPARATOR . $item;
        if (is_dir($path)) {
            removeDir($path);
        } else {
            unlink($path);
        }
    }
    rmdir($dir);
}

/**
 * @return array{front: HttpFront, server: McpServer, http: FakeHttp, vault: Vault, clock: ManualClock, dir: string}
 */
function harness(string $configPath): array
{
    $dir = tempDir();
    $clock = new ManualClock(1700000000);
    $http = new FakeHttp();
    $vault = new Vault($dir, $clock);
    $server = new McpServer($configPath, $http, $vault, $clock, new Redactor(), 60, 10, 3600);
    $front = new HttpFront($server, new Gateway('gateway-token-value', false), new OriginGuard([]), $vault);

    return ['front' => $front, 'server' => $server, 'http' => $http, 'vault' => $vault, 'clock' => $clock, 'dir' => $dir];
}

/**
 * @param array<string, string> $extra
 */
function post(HttpFront $front, array $message, array $extra = []): Rest2Mcp\RpcResponse
{
    $headers = $extra + [
        'Content-Type' => 'application/json',
        'Accept' => 'application/json, text/event-stream',
        'Authorization' => 'Bearer gateway-token-value',
    ];

    return $front->handle('POST', $headers, json_encode($message, JSON_THROW_ON_ERROR));
}

/**
 * @return array<string, mixed>
 */
function decode(Rest2Mcp\RpcResponse $response): array
{
    $decoded = json_decode($response->body, true);
    if (!is_array($decoded)) {
        throw new RuntimeException('Response was not a JSON object: ' . $response->body);
    }

    return $decoded;
}

function sampleConfig(): string
{
    return dirname(__DIR__) . DIRECTORY_SEPARATOR . 'api.json';
}

Test::run('ships a loadable api.json', function (): void {
    $config = Config::load(sampleConfig());
    expectSame('example-api', $config->name, 'name');
    expectSame('https://api.example.com', $config->baseUrl, 'base url');
    expectSame('https://api.example.com/oauth/token', $config->tokenUrl(), 'token url');
    expectSame(2, count($config->endpoints), 'endpoints');
    expect($config->grants['client']->isAutomatic(), 'client grant is server-side');
    expect(!$config->grants['user']->isAutomatic(), 'user grant needs the caller');
});

Test::run('rejects insecure or surprising base URLs', function (): void {
    $cases = [
        'http://api.example.com',
        'https://user:secret@api.example.com',
        'https://api.example.com/root?x=1',
        'file:///tmp/api',
        'http://10.1.2.3',
    ];
    foreach ($cases as $base) {
        try {
            Config::fromArray([
                'name' => 'example-api',
                'base_url' => $base,
                'endpoints' => [],
            ]);
            throw new RuntimeException('accepted ' . $base);
        } catch (ConfigException) {
            expect(true, 'rejected');
        }
    }
    $local = Config::fromArray([
        'name' => 'example-api',
        'base_url' => 'http://127.0.0.1:8080/v1',
        'endpoints' => [],
    ]);
    expectSame('http://127.0.0.1:8080/v1', $local->baseUrl, 'localhost http is allowed');
});

Test::run('rejects an open path or a secret in the query', function (): void {
    $base = [
        'name' => 'example-api',
        'base_url' => 'https://api.example.com',
        'endpoints' => [[
            'name' => 'files',
            'description' => 'Read a file.',
            'path' => '/files/../secret',
            'methods' => ['GET'],
            'auth' => 'none',
            'params' => [],
        ]],
    ];
    try {
        Config::fromArray($base);
        throw new RuntimeException('accepted traversal');
    } catch (ConfigException) {
        expect(true, 'rejected traversal');
    }
    $base['endpoints'][0]['path'] = '/files';
    $base['endpoints'][0]['params'] = [[
        'name' => 'token',
        'in' => 'query',
        'type' => 'string',
        'pattern' => '\\S+',
        'secret' => true,
        'required' => true,
    ]];
    try {
        Config::fromArray($base);
        throw new RuntimeException('accepted query secret');
    } catch (ConfigException) {
        expect(true, 'rejected query secret');
    }
});

Test::run('requires a gateway token and a local origin', function (): void {
    $box = harness(sampleConfig());
    try {
        $missing = $box['front']->handle('POST', [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ], '{"jsonrpc":"2.0","id":1,"method":"ping"}');
        expectSame(401, $missing->status, 'missing bearer');
        $badOrigin = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'ping',
        ], ['Origin' => 'https://evil.example']);
        expectSame(403, $badOrigin->status, 'evil origin');
        $local = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'ping',
        ], ['Origin' => 'http://localhost:8080/']);
        expectSame(400, $local->status, 'ping before initialize');
        expect(str_contains($local->body, 'Mcp-Session-Id'), 'session required');
        expectSame('http://localhost:8080', $local->headers['Access-Control-Allow-Origin'] ?? '', 'reflected origin is normalized');
    } finally {
        removeDir($box['dir']);
    }
});

Test::run('lists only declared tools and reloads api.json', function (): void {
    $dir = tempDir();
    $path = $dir . DIRECTORY_SEPARATOR . 'api.json';
    $config = json_decode((string) file_get_contents(sampleConfig()), true, 32, JSON_THROW_ON_ERROR);
    file_put_contents($path, json_encode($config, JSON_THROW_ON_ERROR));
    $box = harness($path);
    try {
        $started = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => [
                'protocolVersion' => '2025-11-25',
                'capabilities' => new stdClass(),
                'clientInfo' => ['name' => 'test', 'version' => '0'],
            ],
        ]);
        expectSame(200, $started->status, 'initialize status');
        $session = $started->headers['Mcp-Session-Id'] ?? '';
        expect(preg_match('/\A[a-f0-9]{64}\z/', $session) === 1, 'session id');
        $body = decode($started);
        expectSame('2025-11-25', $body['result']['protocolVersion'] ?? null, 'negotiated version');
        $listed = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/list',
        ], ['Mcp-Session-Id' => $session]);
        $tools = decode($listed)['result']['tools'] ?? [];
        $names = array_column($tools, 'name');
        sort($names);
        expectSame(['get_user', 'get_users', 'oauth_authenticate', 'oauth_logout', 'oauth_status', 'post_user', 'post_users'], $names, 'tool names');
        $encoded = json_encode($tools, JSON_THROW_ON_ERROR);
        expect(!str_contains($encoded, 'API_CLIENT_SECRET'), 'env secret name is not a tool field');
        expect(!str_contains($encoded, 'super-secret-value'), 'secret value is absent');

        $config['endpoints'][] = [
            'name' => 'health',
            'description' => 'Health check.',
            'path' => '/health',
            'methods' => ['GET'],
            'auth' => 'none',
            'params' => [],
        ];
        file_put_contents($path, json_encode($config, JSON_THROW_ON_ERROR));
        $again = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 3,
            'method' => 'tools/list',
        ], ['Mcp-Session-Id' => $session]);
        $names = array_column(decode($again)['result']['tools'] ?? [], 'name');
        expect(in_array('get_health', $names, true), 'config reload adds a tool');
    } finally {
        removeDir($box['dir']);
        removeDir($dir);
    }
});

Test::run('keeps tokens on the server and calls only the declared URL', function (): void {
    $box = harness(sampleConfig());
    Env::set('API_CLIENT_ID', 'client-id-value');
    Env::set('API_CLIENT_SECRET', 'client-secret-value');
    try {
        $started = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => ['protocolVersion' => '2025-11-25', 'capabilities' => new stdClass(), 'clientInfo' => ['name' => 'test', 'version' => '0']],
        ]);
        $session = $started->headers['Mcp-Session-Id'] ?? '';
        $headers = ['Mcp-Session-Id' => $session];
        post($box['front'], ['jsonrpc' => '2.0', 'method' => 'notifications/initialized'], $headers);

        $early = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/call',
            'params' => ['name' => 'get_user', 'arguments' => ['_id' => 'abc123abc123abc123abc123']],
        ], $headers);
        $earlyBody = decode($early);
        expect(($earlyBody['result']['isError'] ?? false) === true, 'call before auth is a tool error');
        expectSame([], $box['http']->calls, 'no upstream call before auth');
        expect(!str_contains($early->body, 'access_token'), 'no token field');

        $box['http']->queue[] = new HttpResult(200, json_encode([
            'access_token' => 'secret-access-token-value',
            'refresh_token' => 'secret-refresh-token-value',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'scope' => 'user',
        ], JSON_THROW_ON_ERROR));
        $auth = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 3,
            'method' => 'tools/call',
            'params' => [
                'name' => 'oauth_authenticate',
                'arguments' => ['grant' => 'user', 'username' => 'alice', 'password' => 's3cret-password'],
            ],
        ], $headers);
        expect(!str_contains($auth->body, 'secret-access-token-value'), 'access token is not returned');
        expect(!str_contains($auth->body, 'secret-refresh-token-value'), 'refresh token is not returned');
        expect(!str_contains($auth->body, 'client-secret-value'), 'client secret is not returned');
        expect(!str_contains($auth->body, 's3cret-password'), 'password is not returned');
        expectSame(1, count($box['http']->calls), 'one token request');
        expectSame('https://api.example.com/oauth/token', $box['http']->calls[0]['url'], 'token url');
        expect(str_starts_with($box['http']->calls[0]['headers']['Authorization'] ?? '', 'Basic '), 'client auth is basic');
        expect(!str_contains((string) $box['http']->calls[0]['body'], 'client-secret-value'), 'secret stays out of the form body');
        expect(str_contains((string) $box['http']->calls[0]['body'], 'username=alice'), 'username is posted');

        $disk = '';
        foreach (scandir($box['dir']) ?: [] as $item) {
            if (str_ends_with($item, '.bin')) {
                $disk .= (string) file_get_contents($box['dir'] . DIRECTORY_SEPARATOR . $item);
            }
        }
        expect(!str_contains($disk, 'secret-access-token-value'), 'token is encrypted at rest');

        $box['http']->queue[] = new HttpResult(200, '{"id":"abc123abc123abc123abc123","name":"Ada"}');
        $call = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 4,
            'method' => 'tools/call',
            'params' => ['name' => 'get_user', 'arguments' => ['_id' => 'abc123abc123abc123abc123']],
        ], $headers);
        $result = decode($call);
        expect(($result['result']['isError'] ?? true) === false, 'get user succeeds');
        expectSame('https://api.example.com/user/abc123abc123abc123abc123', $box['http']->calls[1]['url'], 'declared url');
        expectSame('Bearer secret-access-token-value', $box['http']->calls[1]['headers']['Authorization'] ?? '', 'bearer attached');
        expectSame('GET', $box['http']->calls[1]['method'], 'method');

        $bad = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 5,
            'method' => 'tools/call',
            'params' => ['name' => 'get_user', 'arguments' => ['_id' => '../etc/passwd', 'extra' => 'no']],
        ], $headers);
        expect((decode($bad)['result']['isError'] ?? false) === true, 'bad id is rejected');
        expectSame(2, count($box['http']->calls), 'rejected call does not leave the server');

        $open = new HttpFront($box['server'], new Gateway(null, true), new OriginGuard([]), $box['vault']);
        $other = $open->handle('POST', [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json, text/event-stream',
            'Authorization' => 'Bearer other-gateway-token-value',
            'Mcp-Session-Id' => $session,
        ], json_encode([
            'jsonrpc' => '2.0',
            'id' => 6,
            'method' => 'tools/list',
        ], JSON_THROW_ON_ERROR));
        expectSame(404, $other->status, 'session is bound to the gateway credential');
    } finally {
        Env::set('API_CLIENT_ID', null);
        Env::set('API_CLIENT_SECRET', null);
        removeDir($box['dir']);
    }
});

Test::run('blocks redirects and redacts upstream secrets', function (): void {
    $box = harness(sampleConfig());
    Env::set('API_CLIENT_ID', 'client-id-value');
    Env::set('API_CLIENT_SECRET', 'client-secret-value');
    try {
        $started = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => ['protocolVersion' => '2025-11-25', 'capabilities' => new stdClass(), 'clientInfo' => ['name' => 'test', 'version' => '0']],
        ]);
        $headers = ['Mcp-Session-Id' => $started->headers['Mcp-Session-Id'] ?? ''];
        $box['http']->queue[] = new HttpResult(200, json_encode([
            'access_token' => 'secret-access-token-value',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
        ], JSON_THROW_ON_ERROR));
        post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/call',
            'params' => ['name' => 'oauth_authenticate', 'arguments' => ['grant' => 'user', 'username' => 'alice', 'password' => 's3cret-password']],
        ], $headers);

        $box['http']->queue[] = new HttpResult(302, 'gone');
        $redirect = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 3,
            'method' => 'tools/call',
            'params' => ['name' => 'get_users', 'arguments' => ['limit' => 5]],
        ], $headers);
        expect(str_contains($redirect->body, 'Redirects are blocked'), 'redirect is a tool error');
        expect(!str_contains($redirect->body, 'secret-access-token-value'), 'token not in redirect error');
        expectSame(2, count($box['http']->calls), 'redirect is not followed');
        expectSame('https://api.example.com/users?limit=5', $box['http']->calls[1]['url'], 'query is encoded on the configured host');

        $box['http']->queue[] = new HttpResult(200, '{"access_token":"secret-access-token-value","note":"see secret-access-token-value"}');
        $echo = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 4,
            'method' => 'tools/call',
            'params' => ['name' => 'get_users', 'arguments' => []],
        ], $headers);
        expect(!str_contains($echo->body, 'secret-access-token-value'), 'echoed token is redacted');
        expect(str_contains($echo->body, '[redacted]'), 'redaction marker');
    } finally {
        Env::set('API_CLIENT_ID', null);
        Env::set('API_CLIENT_SECRET', null);
        removeDir($box['dir']);
    }
});

Test::run('speaks stateless modern MCP and checks headers', function (): void {
    $box = harness(sampleConfig());
    try {
        $discover = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 'discover-1',
            'method' => 'server/discover',
            'params' => [
                '_meta' => [
                    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                    'io.modelcontextprotocol/clientInfo' => ['name' => 'test', 'version' => '0'],
                    'io.modelcontextprotocol/clientCapabilities' => new stdClass(),
                ],
            ],
        ], [
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'server/discover',
        ]);
        expectSame(200, $discover->status, 'discover status');
        $versions = decode($discover)['result']['supportedVersions'] ?? [];
        expect(in_array('2026-07-28', $versions, true), 'advertises modern');
        expect(in_array('2025-11-25', $versions, true), 'advertises legacy');
        expect(!isset($discover->headers['Mcp-Session-Id']), 'modern discover has no session');

        $mismatch = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/list',
            'params' => [
                '_meta' => ['io.modelcontextprotocol/protocolVersion' => '2026-07-28'],
            ],
        ], [
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
        ]);
        expectSame(400, $mismatch->status, 'header mismatch status');
        expectSame(-32020, decode($mismatch)['error']['code'] ?? null, 'header mismatch code');
    } finally {
        removeDir($box['dir']);
    }
});

Test::run('path parameters cannot escape the configured path', function (): void {
    $dir = tempDir();
    $path = $dir . DIRECTORY_SEPARATOR . 'api.json';
    file_put_contents($path, json_encode([
        'name' => 'example-api',
        'base_url' => 'https://api.example.com',
        'endpoints' => [[
            'name' => 'file',
            'description' => 'Read a file name.',
            'path' => '/files/{name}',
            'methods' => ['GET'],
            'auth' => 'none',
            'params' => [[
                'name' => 'name',
                'in' => 'path',
                'type' => 'string',
                'pattern' => '.+',
                'required' => true,
            ]],
        ]],
    ], JSON_THROW_ON_ERROR));
    $box = harness($path);
    try {
        $started = post($box['front'], [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => ['protocolVersion' => '2025-11-25', 'capabilities' => new stdClass(), 'clientInfo' => ['name' => 'test', 'version' => '0']],
        ]);
        $headers = ['Mcp-Session-Id' => $started->headers['Mcp-Session-Id'] ?? ''];
        foreach (['../secret', 'a/b', 'a%2Fb', "a\nb"] as $value) {
            $response = post($box['front'], [
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'tools/call',
                'params' => ['name' => 'get_file', 'arguments' => ['name' => $value]],
            ], $headers);
            expect((decode($response)['result']['isError'] ?? false) === true, 'rejected ' . json_encode($value));
        }
        expectSame([], $box['http']->calls, 'escaped paths never reach the API');
    } finally {
        removeDir($box['dir']);
        removeDir($dir);
    }
});

Test::run('curl client refuses redirects and pins the protocol', function (): void {
    $options = CurlHttpClient::securityOptions('https://api.example.com/users');
    expectSame(false, $options[CURLOPT_FOLLOWLOCATION], 'redirects off');
    expectSame(0, $options[CURLOPT_MAXREDIRS], 'no redirects');
    expectSame(true, $options[CURLOPT_SSL_VERIFYPEER], 'tls verify');
    expectSame(CURLPROTO_HTTPS, $options[CURLOPT_PROTOCOLS] & CURLPROTO_HTTPS, 'https allowed');
    expectSame(0, $options[CURLOPT_PROTOCOLS] & CURLPROTO_HTTP, 'http not allowed for a remote host');

    $local = CurlHttpClient::securityOptions('http://127.0.0.1:8080/users');
    expect((CURLPROTO_HTTP & $local[CURLOPT_PROTOCOLS]) !== 0, 'http allowed for localhost');
});

Test::run('manual clock is the clock used by the vault', function (): void {
    $clock = new ManualClock(10);
    expectSame(10, $clock->now(), 'clock');
    expect($clock instanceof Clock, 'clock type');
});

$failed = Test::$failed;
fwrite(STDOUT, "\n{$failed} failed, " . Test::$passed . " passed\n");
exit($failed === 0 ? 0 : 1);
