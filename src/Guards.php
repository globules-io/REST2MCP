<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class OriginGuard
{
    /**
     * @param list<string> $allowed normalized origins, empty means localhost only
     */
    public function __construct(private array $allowed)
    {
    }

    public static function fromEnv(): self
    {
        $raw = Env::get('MCP_ALLOWED_ORIGINS');
        if ($raw === null) {
            return new self([]);
        }
        $allowed = [];
        foreach (explode(',', $raw) as $item) {
            $normalized = self::normalize(trim($item));
            if ($normalized !== null) {
                $allowed[] = $normalized;
            }
        }

        return new self($allowed);
    }

    /**
     * @return array{ok: bool, reflect: ?string}
     */
    public function check(?string $origin): array
    {
        if ($origin === null || trim($origin) === '') {
            return ['ok' => true, 'reflect' => null];
        }
        $rebuilt = self::normalize($origin);
        if ($rebuilt === null) {
            return ['ok' => false, 'reflect' => null];
        }
        if ($this->allowed !== []) {
            return in_array($rebuilt, $this->allowed, true)
                ? ['ok' => true, 'reflect' => $rebuilt]
                : ['ok' => false, 'reflect' => null];
        }
        $host = strtolower((string) parse_url($rebuilt, PHP_URL_HOST));
        $local = in_array($host, ['localhost', '127.0.0.1', '::1'], true);

        return $local
            ? ['ok' => true, 'reflect' => $rebuilt]
            : ['ok' => false, 'reflect' => null];
    }

    public static function normalize(string $origin): ?string
    {
        if (strlen($origin) > 200 || preg_match('/[\x00-\x20\x7F]/', $origin) === 1) {
            return null;
        }
        $parts = parse_url($origin);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }
        $path = $parts['path'] ?? '';
        if ($path !== '' && $path !== '/') {
            return null;
        }
        $scheme = strtolower((string) $parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) {
            return null;
        }
        $host = strtolower((string) $parts['host']);
        if (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535)) {
            return null;
        }
        $shown = str_contains($host, ':') ? '[' . $host . ']' : $host;
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';

        return $scheme . '://' . $shown . $port;
    }
}

final class Gateway
{
    public function __construct(
        private ?string $expected,
        private bool $allowUnauthenticated,
    ) {
    }

    public static function fromEnv(): self
    {
        return new self(Env::get('MCP_GATEWAY_TOKEN'), Env::get('MCP_ALLOW_UNAUTHENTICATED') === '1');
    }

    /**
     * @return string bearer hash stored with the session
     */
    public function authorize(?string $header, Vault $vault): string
    {
        $presented = self::bearer($header);
        if ($this->expected !== null) {
            if ($presented === null || !self::equals($this->expected, $presented)) {
                throw new SafeException('Authentication required.');
            }

            return $vault->hash($presented);
        }
        if (!$this->allowUnauthenticated) {
            throw new SafeException('Authentication required.');
        }
        if ($presented !== null) {
            return $vault->hash($presented);
        }

        return $vault->hash('unauthenticated');
    }

    public static function bearer(?string $header): ?string
    {
        if ($header === null) {
            return null;
        }
        if (preg_match('/\ABearer ([!-~]{1,512})\z/', $header) !== 1) {
            return null;
        }

        return substr($header, 7);
    }

    private static function equals(string $expected, string $presented): bool
    {
        return hash_equals(
            hash_hmac('sha256', $expected, 'rest2mcp-gateway', true),
            hash_hmac('sha256', $presented, 'rest2mcp-gateway', true)
        );
    }
}
