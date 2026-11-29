<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class HttpResult
{
    public function __construct(
        public int $status,
        public string $body,
        public bool $truncated = false,
    ) {
    }
}

interface HttpClient
{
    /**
     * @param array<string, string> $headers
     */
    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutSeconds, int $maxBytes): HttpResult;
}

final class CurlHttpClient implements HttpClient
{
    /**
     * Security-sensitive curl options for an upstream URL.
     *
     * @return array<int, mixed>
     */
    public static function securityOptions(string $url): array
    {
        $local = self::isLocalHost($url);
        $httpsOnly = !self::isHttp($url);
        $options = [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
            CURLOPT_PROTOCOLS => $httpsOnly ? CURLPROTO_HTTPS : (CURLPROTO_HTTPS | CURLPROTO_HTTP),
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = $httpsOnly ? 'https' : 'https,http';
            $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        }
        if ($local && Env::get('REST2MCP_INSECURE_TLS') === '1') {
            $options[CURLOPT_SSL_VERIFYPEER] = false;
            $options[CURLOPT_SSL_VERIFYHOST] = 0;
        }

        return $options;
    }

    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutSeconds, int $maxBytes): HttpResult
    {
        if (!function_exists('curl_init')) {
            throw new SafeException('The server cannot make HTTP requests.');
        }
        $handle = curl_init($url);
        if ($handle === false) {
            throw new SafeException('The API request could not be started.');
        }

        $received = '';
        $truncated = false;
        $headerLines = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/[\r\n\0]/', $name . $value) === 1) {
                throw new SafeException('A request header was rejected.');
            }
            $headerLines[] = $name . ': ' . $value;
        }

        $options = self::securityOptions($url) + [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HEADER => false,
            CURLOPT_TIMEOUT => $timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $timeoutSeconds),
            CURLOPT_USERAGENT => 'rest2mcp/1.0',
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$received, &$truncated, $maxBytes): int {
                unset($curl);
                if ($truncated) {
                    return 0;
                }
                $received .= $chunk;
                if (strlen($received) > $maxBytes) {
                    $received = substr($received, 0, $maxBytes);
                    $truncated = true;
                    return 0;
                }

                return strlen($chunk);
            },
        ];
        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($handle, $options);

        $ok = curl_exec($handle);
        $errno = curl_errno($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);

        // Aborting the write function once the cap is hit returns an error even though the status is known.
        if ($truncated && $status >= 100) {
            return new HttpResult($status, $received, true);
        }
        if ($ok === false || $errno !== 0 || $status < 100) {
            throw new SafeException('The API request failed before a response was received.');
        }

        return new HttpResult($status, $received, false);
    }

    private static function isLocalHost(string $url): bool
    {
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));

        return in_array($host, ['localhost', '127.0.0.1', '::1'], true);
    }

    private static function isHttp(string $url): bool
    {
        return strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'http';
    }
}
