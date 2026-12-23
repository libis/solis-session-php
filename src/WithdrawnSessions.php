<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * The sessions identity ended before their tokens expire: someone signed out,
 * or their account was disabled or got a new password. Identity publishes them
 * next to its keys.
 *
 * Read again every 30 seconds, so that is how long a withdrawn session can
 * still open this service; without `cache_dir` every PHP-FPM request reads it.
 * Identity being out of reach signs nobody out: the last list stays in use, and
 * it is logged. An identity without the list has withdrawn nothing.
 */
final class WithdrawnSessions
{
    public const TTL = 30;
    /** How long the last list is kept for when identity is out of reach. */
    private const KEEP = 86400;

    /** @var callable(string):string */
    private $fetcher;

    /** @param callable(string):string|null $fetcher HTTP getter; '' when identity has no list */
    public function __construct(private string $url, private SmallCache $cache, ?callable $fetcher = null)
    {
        $this->fetcher = $fetcher ?? [self::class, 'httpGet'];
    }

    /** The list beside identity's keys, or null when $jwksUrl is not identity's. */
    public static function beside(string $jwksUrl, SmallCache $cache, ?callable $fetcher = null): ?self
    {
        return str_ends_with($jwksUrl, '/.well-known/jwks.json')
            ? new self(substr($jwksUrl, 0, -strlen('jwks.json')) . 'withdrawn-sessions.json', $cache, $fetcher)
            : null;
    }

    /** @param array<string,mixed> $claims verified claims */
    public function withdrawn(array $claims): bool
    {
        $list = $this->current();
        $sid  = (string) ($claims['sid'] ?? '');
        $sid  = $sid === '' ? null : hash('sha256', $sid);
        if ($sid !== null && isset($list['sessions'][$sid])) {
            return true;
        }
        $entries = $list['accounts'][hash('sha256', (string) ($claims['sub'] ?? ''))] ?? [];
        foreach (is_array($entries) ? $entries : [] as $e) {
            if (!empty($e['sessions_only']) && $sid === null) {
                continue;
            }
            if (isset($e['keep']) && $e['keep'] === $sid) {
                continue;
            }
            if ((int) ($claims['iat'] ?? 0) < (int) ($e['before'] ?? 0)) {
                return true;
            }
        }
        return false;
    }

    /** @return array{sessions:array<string,mixed>,accounts:array<string,mixed>} */
    private function current(): array
    {
        $key  = 'withdrawn:' . $this->url;
        $last = $this->cache->get($key)[0] ?? null;
        if (is_array($last) && time() - (int) $last['at'] < self::TTL) {
            return $last['list'];
        }
        $list = is_array($last) ? $last['list'] : ['sessions' => [], 'accounts' => []];
        try {
            $body = ($this->fetcher)($this->url);
            $data = $body === '' ? [] : json_decode($body, true);
            if (!is_array($data)) {
                throw new Exception('invalid JSON');
            }
            $part = static fn (string $k): array => is_array($data[$k] ?? null) ? $data[$k] : [];
            $list = ['sessions' => $part('sessions'), 'accounts' => $part('accounts')];
        } catch (\Throwable $e) {
            error_log('[solis-session] the list of withdrawn sessions cannot be read, the last one stays in use ('
                . $this->url . ': ' . $e->getMessage() . ')');
        }
        $this->cache->set($key, ['at' => time(), 'list' => $list], self::KEEP);
        return $list;
    }

    private static function httpGet(string $url): string
    {
        $context = stream_context_create(['http' => ['timeout' => 3, 'ignore_errors' => true, 'follow_location' => 0]]);
        $body    = @file_get_contents($url, false, $context);
        if ($body === false) {
            throw new Exception('no answer');
        }
        $status = preg_match('/\AHTTP\/\S+ (\d{3})/', (string) ($http_response_header[0] ?? ''), $m) ? (int) $m[1] : 0;
        if ($status === 404) {
            return '';
        }
        if ($status < 200 || $status > 299) {
            throw new Exception("status $status");
        }
        return $body;
    }
}
