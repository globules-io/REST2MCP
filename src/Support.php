<?php

declare(strict_types=1);

namespace Rest2Mcp;

interface Clock
{
    public function now(): int;
}

final class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}

final class ManualClock implements Clock
{
    public function __construct(public int $now)
    {
    }

    public function now(): int
    {
        return $this->now;
    }
}

/**
 * Message is safe to return to an MCP client. Do not put secrets in it.
 */
final class SafeException extends \RuntimeException
{
}

final class ConfigException extends \RuntimeException
{
}

final class Json
{
    public static function encode(mixed $value): string
    {
        return json_encode(
            $value,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE
        );
    }

    /**
     * Decode a JSON object. An empty object becomes an empty array.
     *
     * @return array<string, mixed>
     */
    public static function decodeObject(string $raw): array
    {
        $trim = ltrim($raw);
        if ($trim === '' || $trim[0] !== '{') {
            throw new SafeException('Request body must be a JSON object.');
        }

        try {
            $decoded = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new SafeException('Request body is not valid JSON.');
        }

        if (!is_array($decoded)) {
            throw new SafeException('Request body must be a JSON object.');
        }

        if (array_is_list($decoded)) {
            if ($decoded === []) {
                return [];
            }
            throw new SafeException('Request body must be a JSON object.');
        }

        return $decoded;
    }
}

final class Env
{
    public static function load(string $path): void
    {
        if (!is_file($path)) {
            return;
        }

        $lines = file($path, FILE_IGNORE_NEW_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (str_starts_with($line, 'export ')) {
                $line = trim(substr($line, 7));
            }
            $eq = strpos($line, '=');
            if ($eq === false) {
                continue;
            }
            $name = trim(substr($line, 0, $eq));
            $value = trim(substr($line, $eq + 1));
            if (!preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/', $name)) {
                continue;
            }
            if (
                (str_starts_with($value, '"') && str_ends_with($value, '"') && strlen($value) >= 2)
                || (str_starts_with($value, "'") && str_ends_with($value, "'") && strlen($value) >= 2)
            ) {
                $value = substr($value, 1, -1);
            }
            if (preg_match('/[\r\n\0]/', $value) === 1) {
                continue;
            }
            if (self::get($name) !== null) {
                continue;
            }
            self::set($name, $value);
        }
    }

    public static function get(string $name): ?string
    {
        $value = getenv($name);
        if (!is_string($value) || $value === '') {
            $value = $_ENV[$name] ?? $_SERVER[$name] ?? null;
        }
        if (!is_string($value) || $value === '') {
            return null;
        }

        return $value;
    }

    public static function getInt(string $name, int $default, int $min, int $max): int
    {
        $raw = self::get($name);
        if ($raw === null || preg_match('/\A[1-9]\d*\z/', $raw) !== 1) {
            return $default;
        }
        $value = (int) $raw;

        return max($min, min($max, $value));
    }

    public static function set(string $name, ?string $value): void
    {
        if ($value === null || $value === '') {
            putenv($name);
            unset($_ENV[$name], $_SERVER[$name]);
            return;
        }
        putenv($name . '=' . $value);
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
    }
}

final class Redactor
{
    /**
     * @param list<string> $secrets
     */
    public function redact(string $text, array $secrets = []): string
    {
        $text = preg_replace(
            '/("(?:access_token|refresh_token|id_token|client_secret|password|secret)"\s*:\s*")(?:\\\\.|[^"\\\\])*(")/i',
            '$1[redacted]$2',
            $text
        ) ?? $text;

        $text = preg_replace(
            '/\b(password|client_secret|refresh_token|access_token)=([^&\s]+)/i',
            '$1=[redacted]',
            $text
        ) ?? $text;

        $text = preg_replace('/\b(Bearer)\s+\S+/i', '$1 [redacted]', $text) ?? $text;

        foreach ($secrets as $secret) {
            if (!is_string($secret) || strlen($secret) < 4) {
                continue;
            }
            $text = str_replace($secret, '[redacted]', $text);
            $encoded = rawurlencode($secret);
            if ($encoded !== $secret) {
                $text = str_replace($encoded, '[redacted]', $text);
            }
        }

        return $text;
    }

    /**
     * @param list<string> $secrets
     */
    public function redactValue(mixed $value, array $secrets): mixed
    {
        if (is_string($value)) {
            return $this->redact($value, $secrets);
        }
        if (!is_array($value)) {
            return $value;
        }

        $out = [];
        foreach ($value as $key => $item) {
            if (is_string($key) && preg_match('/\A(access_token|refresh_token|id_token|client_secret|password|secret|authorization)\z/i', $key) === 1) {
                $out[$key] = '[redacted]';
                continue;
            }
            $out[$key] = $this->redactValue($item, $secrets);
        }

        return $out;
    }
}
