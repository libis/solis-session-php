<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Trades a credential for this application's own token at solis-identity's
 * `POST /<tenant>/<application>/auth/token`: the counterpart of the Ruby gem's
 * SessionExchange and ApiKeyExchange.
 *
 * - forSession(): the browser's `solis_session` cookie. An application whose
 *   roles travel in a token of its own (token format bearer or bff, every
 *   workspace project) is left out of the shared session to keep the cookie
 *   small, so its own token has to be fetched. A member without a role, or a
 *   caller from another workspace, gets a token with no roles.
 * - forApiKey(): `Authorization: ApiKey <key>`, for machine callers.
 *
 * Tokens are cached per session (`sid`, else `jti`) or key, and per token URL,
 * until shortly before they (or the session) expire, so one session costs one
 * exchange. In memory for the life of the object (bounded: expired entries go
 * first, then the oldest) and, with `cache_dir`, in files there too, which is
 * what survives across PHP-FPM requests. Files are written 0600: they hold
 * bearer tokens.
 */
final class TokenExchange
{
    public const REFRESH_SKEW = 30;
    public const MAX_ENTRIES  = 10000;

    private string $cookieName;
    private int $timeout;
    private ?string $cacheDir;
    private int $maxEntries;

    /** @var callable(string,array<int,string>):array{0:int,1:string}|null */
    private $transport;

    /** @var callable():int */
    private $clock;

    /** @var array<string,array{token:string,until:int,at:int}> */
    private array $cache = [];

    /**
     * @param array{cookie_name?:string, timeout?:int, cache_dir?:string,
     *   transport?:callable, clock?:callable, max_entries?:int} $options
     *   transport is a test seam: fn(url, headers[]): [status, body] (a POST)
     */
    public function __construct(array $options = [])
    {
        $this->cookieName = (string) ($options['cookie_name'] ?? Session::COOKIE_NAME);
        $this->timeout    = (int) ($options['timeout'] ?? 5);
        $dir = isset($options['cache_dir']) ? rtrim((string) $options['cache_dir'], '/') : '';
        $this->cacheDir   = $dir === '' ? null : $dir;
        $this->transport  = $options['transport'] ?? null;
        $this->clock      = $options['clock'] ?? static fn (): int => time();
        $this->maxEntries = (int) ($options['max_entries'] ?? self::MAX_ENTRIES);
    }

    /**
     * The application token for $sessionToken (already verified by the caller:
     * signature, expiry, typ session) at $tokenUrl. Throws Exception when
     * identity refuses or cannot be reached.
     *
     * @param array<string,mixed> $sessionPayload
     */
    public function forSession(string $sessionToken, array $sessionPayload, string $tokenUrl): string
    {
        $id  = (string) ($sessionPayload['sid'] ?? $sessionPayload['jti'] ?? $sessionToken);
        $exp = (int) ($sessionPayload['exp'] ?? 0);
        return $this->cached('session', $tokenUrl, $id, $exp, function () use ($sessionToken, $tokenUrl) {
            return $this->requestToken($tokenUrl, ['Cookie: ' . $this->cookieName . '=' . $sessionToken]);
        });
    }

    /** A short-lived Bearer token for $apiKey at $tokenUrl. Throws Exception on failure. */
    public function forApiKey(string $apiKey, string $tokenUrl): string
    {
        if (trim($apiKey) === '') {
            throw new Exception('api_key is required');
        }
        return $this->cached('api_key', $tokenUrl, $apiKey, 0, function () use ($apiKey, $tokenUrl) {
            return $this->requestToken($tokenUrl, ['Authorization: ApiKey ' . $apiKey]);
        });
    }

    /** Drops the cached token of one key at one route: it stopped holding. */
    public function forget(string $apiKey, string $tokenUrl): void
    {
        $key = self::cacheKey('api_key', $tokenUrl, $apiKey);
        unset($this->cache[$key]);
        if ($this->cacheDir !== null) {
            @unlink($this->cacheDir . '/solis_token_' . $key . '.json');
        }
    }

    public function clear(): void
    {
        $this->cache = [];
    }

    public function size(): int
    {
        return count($this->cache);
    }

    // ── Internals ───────────────────────────────────────────────────────────

    /** @param callable():array{0:string,1:int} $fetch */
    private function cached(string $kind, string $tokenUrl, string $id, int $limitExp, callable $fetch): string
    {
        $key = self::cacheKey($kind, $tokenUrl, $id);
        $now = ($this->clock)();

        $hit = $this->cache[$key] ?? $this->readFile($key);
        if ($hit !== null && $now < $hit['until']) {
            return $hit['token'];
        }

        [$token, $expiresIn] = $fetch();
        $appExp = self::expiry($token) ?? ($now + $expiresIn);
        $until  = min($appExp, $limitExp > 0 ? $limitExp : $appExp) - self::REFRESH_SKEW;

        if (count($this->cache) >= $this->maxEntries) {
            $this->prune($now);
        }
        $this->cache[$key] = ['token' => $token, 'until' => $until, 'at' => $now];
        $this->writeFile($key, $this->cache[$key]);
        return $token;
    }

    /** Hashed: the key holds a session token or an API key. */
    private static function cacheKey(string $kind, string $tokenUrl, string $id): string
    {
        return hash('sha256', $kind . "\0" . $tokenUrl . "\0" . $id);
    }

    /**
     * @param array<int,string> $headers
     * @return array{0:string,1:int} [access_token, expires_in]
     */
    private function requestToken(string $tokenUrl, array $headers): array
    {
        $headers[] = 'Accept: application/json';
        try {
            [$status, $body] = $this->send($tokenUrl, $headers);
        } catch (Exception $e) {
            throw new Exception("token exchange at $tokenUrl failed: " . $e->getMessage(), 0, $e);
        }
        if ($status < 200 || $status >= 300) {
            throw new Exception("identity refused the token exchange ($status) at $tokenUrl", $status);
        }
        $data  = json_decode($body, true);
        $token = is_array($data) ? (string) ($data['access_token'] ?? '') : '';
        if ($token === '') {
            throw new Exception("no access_token from $tokenUrl");
        }
        $expiresIn = (int) ($data['expires_in'] ?? 300);
        return [$token, $expiresIn > 0 ? $expiresIn : 300];
    }

    /**
     * @param array<int,string> $headers
     * @return array{0:int,1:string}
     */
    private function send(string $url, array $headers): array
    {
        if ($this->transport !== null) {
            return ($this->transport)($url, $headers);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => '',
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT        => $this->timeout,
        ]);
        $resp = curl_exec($ch);
        if ($resp === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new Exception("request failed: $err");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return [$status, (string) $resp];
    }

    private function prune(int $now): void
    {
        $this->cache = array_filter($this->cache, static fn (array $v): bool => $v['until'] > $now);
        if (count($this->cache) < $this->maxEntries) {
            return;
        }
        uasort($this->cache, static fn (array $a, array $b): int => $a['at'] <=> $b['at']);
        $this->cache = array_slice($this->cache, count($this->cache) - $this->maxEntries + 1, null, true);
    }

    /** @return array{token:string,until:int,at:int}|null */
    private function readFile(string $key): ?array
    {
        if ($this->cacheDir === null) {
            return null;
        }
        $raw = @file_get_contents($this->cacheDir . '/solis_token_' . $key . '.json');
        $data = $raw === false ? null : json_decode($raw, true);
        if (!is_array($data) || !isset($data['token'], $data['until'])) {
            return null;
        }
        return ['token' => (string) $data['token'], 'until' => (int) $data['until'], 'at' => (int) ($data['at'] ?? 0)];
    }

    /** @param array{token:string,until:int,at:int} $entry */
    private function writeFile(string $key, array $entry): void
    {
        if ($this->cacheDir === null) {
            return;
        }
        $path = $this->cacheDir . '/solis_token_' . $key . '.json';
        $tmp  = $path . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, (string) json_encode($entry)) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $path);
        }
    }

    /** The `exp` of a JWT, read without verifying (it only bounds the cache). */
    private static function expiry(string $token): ?int
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }
        try {
            $payload = json_decode(Jwks::b64uDecode($parts[1]), true);
        } catch (\Throwable) {
            return null;
        }
        return is_array($payload) && isset($payload['exp']) ? (int) $payload['exp'] : null;
    }
}
