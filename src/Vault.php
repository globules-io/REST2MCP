<?php

declare(strict_types=1);

namespace Rest2Mcp;

final class TokenRecord
{
    public function __construct(
        public string $accessToken,
        public ?string $refreshToken,
        public int $expiresAt,
        public string $tokenType,
        public string $scope,
        public string $cacheKey,
    ) {
    }

    public function expired(int $now, int $leeway = 30): bool
    {
        if ($this->expiresAt === 0) {
            return false;
        }

        return $now >= ($this->expiresAt - $leeway);
    }

    /**
     * @return array<string, mixed>
     */
    public function publicView(int $now): array
    {
        return [
            'authenticated' => !$this->expired($now, 0),
            'token_type' => $this->tokenType,
            'scope' => $this->scope,
            'expires_at' => $this->expiresAt > 0 ? gmdate('Y-m-d\TH:i:s\Z', $this->expiresAt) : null,
            'expires_in' => $this->expiresAt > 0 ? max(0, $this->expiresAt - $now) : null,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'accessToken' => $this->accessToken,
            'refreshToken' => $this->refreshToken,
            'expiresAt' => $this->expiresAt,
            'tokenType' => $this->tokenType,
            'scope' => $this->scope,
            'cacheKey' => $this->cacheKey,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): ?self
    {
        if (!isset($data['accessToken'], $data['tokenType'], $data['cacheKey']) || !is_string($data['accessToken']) || !is_string($data['tokenType']) || !is_string($data['cacheKey'])) {
            return null;
        }
        $refresh = $data['refreshToken'] ?? null;
        if ($refresh !== null && !is_string($refresh)) {
            return null;
        }

        return new self(
            $data['accessToken'],
            $refresh,
            is_int($data['expiresAt'] ?? null) ? $data['expiresAt'] : 0,
            $data['tokenType'],
            is_string($data['scope'] ?? null) ? $data['scope'] : '',
            $data['cacheKey'],
        );
    }
}

final class SessionRecord
{
    /**
     * @param array<string, TokenRecord> $tokens
     * @param list<int> $calls
     * @param list<int> $auths
     */
    public function __construct(
        public string $id,
        public string $protocol,
        public string $bearerHash,
        public int $createdAt,
        public bool $initialized,
        public array $tokens = [],
        public array $calls = [],
        public array $auths = [],
    ) {
    }

    public function allow(string $bucket, int $limit, int $window, int $now): bool
    {
        $current = $bucket === 'auth' ? $this->auths : $this->calls;
        $kept = [];
        foreach ($current as $timestamp) {
            if ($timestamp > $now - $window) {
                $kept[] = $timestamp;
            }
        }
        if (count($kept) >= $limit) {
            if ($bucket === 'auth') {
                $this->auths = $kept;
            } else {
                $this->calls = $kept;
            }

            return false;
        }
        $kept[] = $now;
        if ($bucket === 'auth') {
            $this->auths = $kept;
        } else {
            $this->calls = $kept;
        }

        return true;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $tokens = [];
        foreach ($this->tokens as $name => $token) {
            $tokens[$name] = $token->toArray();
        }

        return [
            'v' => 1,
            'id' => $this->id,
            'protocol' => $this->protocol,
            'bearerHash' => $this->bearerHash,
            'createdAt' => $this->createdAt,
            'initialized' => $this->initialized,
            'tokens' => $tokens,
            'calls' => $this->calls,
            'auths' => $this->auths,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): ?self
    {
        if (!isset($data['id'], $data['protocol'], $data['bearerHash']) || !is_string($data['id']) || !is_string($data['protocol']) || !is_string($data['bearerHash'])) {
            return null;
        }
        $tokens = [];
        if (isset($data['tokens']) && is_array($data['tokens'])) {
            foreach ($data['tokens'] as $name => $tokenData) {
                if (!is_string($name) || !is_array($tokenData)) {
                    continue;
                }
                $token = TokenRecord::fromArray($tokenData);
                if ($token instanceof TokenRecord) {
                    $tokens[$name] = $token;
                }
            }
        }
        $calls = self::intList($data['calls'] ?? []);
        $auths = self::intList($data['auths'] ?? []);

        return new self(
            $data['id'],
            $data['protocol'],
            $data['bearerHash'],
            is_int($data['createdAt'] ?? null) ? $data['createdAt'] : 0,
            ($data['initialized'] ?? false) === true,
            $tokens,
            $calls,
            $auths,
        );
    }

    /**
     * @return list<int>
     */
    private static function intList(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }
        $out = [];
        foreach ($value as $item) {
            if (is_int($item)) {
                $out[] = $item;
            }
        }

        return $out;
    }
}

final class Vault
{
    private string $key;

    public function __construct(
        private string $dir,
        private Clock $clock,
    ) {
        if (!is_dir($this->dir) && !mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            throw new SafeException('Token storage is not writable.');
        }
        $this->key = $this->loadKey($this->dir . '/store.key');
    }

    public function hash(string $value): string
    {
        return hash_hmac('sha256', $value, $this->key);
    }

    public function createSession(string $protocol, string $bearerHash, int $ttl): SessionRecord
    {
        $this->collectExpired($ttl);
        $record = new SessionRecord(bin2hex(random_bytes(32)), $protocol, $bearerHash, $this->clock->now(), false);
        $this->writeSession($record);

        return $record;
    }

    public function readSession(string $id, int $ttl): ?SessionRecord
    {
        $path = $this->sessionPath($id);
        if ($path === null) {
            return null;
        }
        $record = $this->readRecord($path);
        if (!$record instanceof SessionRecord) {
            return null;
        }
        if ($this->clock->now() - $record->createdAt > $ttl) {
            $this->deleteSession($id);
            return null;
        }

        return $record;
    }

    public function writeSession(SessionRecord $session): void
    {
        $path = $this->sessionPath($session->id);
        if ($path === null) {
            throw new SafeException('Invalid session.');
        }
        $this->write($path, Json::encode($session->toArray()));
    }

    public function deleteSession(string $id): void
    {
        $path = $this->sessionPath($id);
        if ($path !== null && is_file($path)) {
            unlink($path);
        }
    }

    public function readSubject(string $bearerHash): SessionRecord
    {
        $path = $this->namedPath('u-', $bearerHash);
        if ($path === null) {
            return new SessionRecord($bearerHash, 'subject', $bearerHash, $this->clock->now(), true);
        }
        $record = $this->readRecord($path);

        return $record ?? new SessionRecord($bearerHash, 'subject', $bearerHash, $this->clock->now(), true);
    }

    public function writeSubject(SessionRecord $subject): void
    {
        $path = $this->namedPath('u-', $subject->id);
        if ($path === null) {
            throw new SafeException('Invalid subject.');
        }
        $this->write($path, Json::encode($subject->toArray()));
    }

    public function readAppToken(string $cacheKey): ?TokenRecord
    {
        $path = $this->namedPath('a-', $cacheKey);
        if ($path === null || !is_file($path)) {
            return null;
        }
        $plain = $this->readPlain($path);
        if ($plain === null) {
            return null;
        }
        try {
            $data = json_decode($plain, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (!is_array($data)) {
            return null;
        }

        return TokenRecord::fromArray($data);
    }

    public function writeAppToken(string $cacheKey, TokenRecord $token): void
    {
        $path = $this->namedPath('a-', $cacheKey);
        if ($path === null) {
            throw new SafeException('Invalid token cache key.');
        }
        $this->write($path, Json::encode($token->toArray()));
    }

    public function deleteAppToken(string $cacheKey): void
    {
        $path = $this->namedPath('a-', $cacheKey);
        if ($path !== null && is_file($path)) {
            unlink($path);
        }
    }

    private function loadKey(string $path): string
    {
        if (!is_file($path)) {
            $handle = fopen($path, 'xb');
            if ($handle !== false) {
                fwrite($handle, random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
                fclose($handle);
                chmod($path, 0600);
            }
        }
        $key = file_get_contents($path);
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new SafeException('Token storage key is invalid.');
        }

        return $key;
    }

    private function sessionPath(string $id): ?string
    {
        return $this->namedPath('s-', $id);
    }

    private function namedPath(string $prefix, string $id): ?string
    {
        if (preg_match('/\A[a-f0-9]{64}\z/', $id) !== 1) {
            return null;
        }

        return $this->dir . '/' . $prefix . $id . '.bin';
    }

    private function readRecord(string $path): ?SessionRecord
    {
        $plain = $this->readPlain($path);
        if ($plain === null) {
            return null;
        }
        try {
            $data = json_decode($plain, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (!is_array($data)) {
            return null;
        }

        return SessionRecord::fromArray($data);
    }

    private function readPlain(string $path): ?string
    {
        if (!is_file($path)) {
            return null;
        }
        $size = filesize($path);
        if ($size === false || $size < 4 || $size > 262144) {
            return null;
        }
        $raw = file_get_contents($path);
        if (!is_string($raw)) {
            return null;
        }

        return $this->open($raw);
    }

    private function write(string $path, string $plain): void
    {
        $lockPath = $path . '.lock';
        $lock = fopen($lockPath, 'cb');
        if ($lock === false) {
            throw new SafeException('Token storage is not writable.');
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new SafeException('Token storage is busy.');
            }
            $tmp = $path . '.tmp';
            if (file_put_contents($tmp, $this->seal($plain), LOCK_EX) === false) {
                throw new SafeException('Token storage is not writable.');
            }
            chmod($tmp, 0600);
            if (is_file($path)) {
                unlink($path);
            }
            if (!rename($tmp, $path)) {
                throw new SafeException('Token storage is not writable.');
            }
            chmod($path, 0600);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function seal(string $plain): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $cipher = sodium_crypto_secretbox($plain, $nonce, $this->key);

        return 'R2M1' . $nonce . $cipher;
    }

    private function open(string $payload): ?string
    {
        $offset = 4 + SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (!str_starts_with($payload, 'R2M1') || strlen($payload) < $offset + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }
        $nonce = substr($payload, 4, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $cipher = substr($payload, $offset);
        $plain = sodium_crypto_secretbox_open($cipher, $nonce, $this->key);

        return is_string($plain) ? $plain : null;
    }

    private function collectExpired(int $ttl): void
    {
        $paths = glob($this->dir . '/s-*.bin');
        if (!is_array($paths)) {
            return;
        }
        $now = $this->clock->now();
        foreach ($paths as $path) {
            if (!is_string($path)) {
                continue;
            }
            $record = $this->readRecord($path);
            if (!$record instanceof SessionRecord || $now - $record->createdAt > $ttl) {
                unlink($path);
            }
        }
    }
}
