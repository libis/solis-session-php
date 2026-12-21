<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Sends a browser through solis-lobby once per login session per service: the
 * PHP counterpart of Solis::Session::LobbyGate.
 *
 * The lobby hands back a signed pass (cookie `solis_lobby_pass`) naming the
 * session's `sid` and the services it has cleared. While the pass matches the
 * session, requests are decided here: one signature check, no network (with
 * `cache_dir`, which keeps the lobby's keys between requests). A new login has
 * a new `sid`, so the person goes through once more.
 *
 * It fails OPEN, always: every doubt (the lobby down, its keys unreachable, no
 * `sid`, a redirect loop, any exception) lets the request through. The exact
 * inverse of PolicyClient; the two must never share a default.
 *
 * `_lobby_counter` travels inside `return_to`. It is deliberately not the
 * sign-in's `_counter`, so neither loop can trip the other.
 */
final class LobbyGate
{
    public const COOKIE_NAME   = 'solis_lobby_pass';
    public const COUNTER_PARAM = '_lobby_counter';

    private const LOG_INTERVAL = 60;

    private string $url;
    private string $issuer;
    private bool $enabled;
    private int $maxRedirects;
    private string $cookieName;
    private string $healthUrl;
    private int $healthTimeoutMs;
    private int $healthTtl;
    private Jwks $jwks;
    private SmallCache $cache;

    /** @var callable():bool */
    private $healthCheck;

    /** @var callable(string):void */
    private $logger;

    /**
     * The gate, or null (no gate) when $options is absent or incomplete: an
     * incomplete one is logged and does nothing, rather than break the app.
     *
     * @param array<string,mixed>|null $options
     */
    public static function build(?array $options, ?string $serviceName, ?string $cacheDir = null): ?self
    {
        if ($options === null || $options === []) {
            return null;
        }
        $missing = [];
        foreach (['url', 'issuer'] as $key) {
            if (trim((string) ($options[$key] ?? '')) === '') {
                $missing[] = $key;
            }
        }
        if (trim((string) $serviceName) === '') {
            $missing[] = 'service_name';
        }
        if ($missing !== []) {
            $log = $options['logger'] ?? 'error_log';
            $log('[solis-session] lobby: disabled — missing ' . implode(', ', $missing));
            return null;
        }
        return new self($options, (string) $serviceName, $cacheDir);
    }

    /**
     * @param array{url:string, issuer:string, jwks_url?:string, enabled?:bool,
     *   max_redirects?:int, cookie_name?:string, jwks_ttl?:int, health_url?:string,
     *   health_timeout_ms?:int, health_ttl?:int, jwks?:Jwks, health_check?:callable,
     *   logger?:callable} $options
     *
     * url:        the lobby as the BROWSER reaches it, mountpoint included
     * issuer:     the `iss` a pass must carry (the lobby's LOBBY_ISSUER)
     * jwks_url / health_url: as this server reaches it; default <url>/.well-known/jwks.json and <url>/_health
     * enabled:    default true; SOLIS_LOBBY_ENABLED=false also turns the gate off
     * max_redirects: let the request through after this many trips (default 5)
     * jwks, health_check, logger: test seams
     */
    public function __construct(array $options, private string $serviceName, ?string $cacheDir = null)
    {
        $this->url             = rtrim((string) $options['url'], '/');
        $this->issuer          = (string) $options['issuer'];
        $this->enabled         = ($options['enabled'] ?? true) !== false;
        $this->maxRedirects    = (int) ($options['max_redirects'] ?? 5);
        $this->cookieName      = (string) ($options['cookie_name'] ?? self::COOKIE_NAME);
        $this->healthUrl       = (string) ($options['health_url'] ?? $this->url . '/_health');
        $this->healthTimeoutMs = (int) ($options['health_timeout_ms'] ?? 300);
        $this->healthTtl       = (int) ($options['health_ttl'] ?? 30);
        $this->healthCheck     = $options['health_check'] ?? fn (): bool => $this->probe();
        $this->logger          = $options['logger'] ?? static function (string $m): void {
            error_log($m);
        };
        $this->cache = new SmallCache($cacheDir);

        $jwksUrl    = (string) ($options['jwks_url'] ?? $this->url . '/.well-known/jwks.json');
        $this->jwks = $options['jwks'] ?? new Jwks($jwksUrl, (int) ($options['jwks_ttl'] ?? 3600),
            $cacheDir === null || $cacheDir === '' ? null : rtrim($cacheDir, '/') . '/solis_jwks_' . md5($jwksUrl) . '.json',
            static function (string $url): string {
                [$status, $body] = Http::request('GET', $url, [], null, 2000, 1000);
                if ($status < 200 || $status >= 300) {
                    throw new Exception("HTTP $status from $url");
                }
                return $body;
            });
    }

    /** Off by option, or without a config edit: SOLIS_LOBBY_ENABLED=false. */
    public function enabled(): bool
    {
        return $this->enabled
            && !in_array(strtolower(trim((string) getenv('SOLIS_LOBBY_ENABLED'))), ['0', 'false', 'no', 'off'], true);
    }

    /**
     * Decides one authenticated request: the redirect to send, or null to
     * proceed. Never throws.
     *
     * @param string $url        the request's URL as the browser sent it
     * @param bool   $fromCookie whether the session came from the cookie (a Bearer is a machine caller)
     */
    public function responseFor(Claims $claims, string $url, bool $fromCookie): ?Response
    {
        try {
            if (!$fromCookie || $this->bypass($claims)) {
                return null;
            }
            // Its keys could not be had a moment ago: not a slow try per visit.
            $down = 'lobby_keys_down ' . $this->url;
            if ($this->cache->get($down) !== null) {
                return null;
            }
            try {
                $cleared = $this->cleared($claims);
            } catch (JwksUnavailableException $e) {
                $this->cache->set($down, true, $this->healthTtl);
                // No verdict about the pass, and the lobby is probably down too.
                $this->warn('jwks', 'lobby: pass unverifiable (' . $e->getMessage() . ') — letting request through');
                return null;
            }
            if (!$cleared) {
                return $this->toLobby($url);
            }
            // Back from the lobby: drop the loop counter from the address.
            return Url::param($url, self::COUNTER_PARAM) === null
                ? null : Response::redirect(Url::without($url, self::COUNTER_PARAM));
        } catch (\Throwable $e) {
            $this->warn('error', 'lobby: ' . $e::class . ': ' . $e->getMessage() . ' — letting request through');
            return null;
        }
    }

    // ── Which requests the lobby may interrupt ──────────────────────────────

    private function bypass(Claims $claims): bool
    {
        if (!$this->enabled() || !self::navigation()) {
            return true;
        }
        if ((string) $claims->get('sid', '') === '') {
            $this->warn('no_sid', 'lobby: session token has no sid — letting request through');
            return true;
        }
        return false;
    }

    /** A top-level page load. Fetch metadata decides where the browser sends it. */
    private static function navigation(): bool
    {
        $mode = (string) ($_SERVER['HTTP_SEC_FETCH_MODE'] ?? '');
        $dest = (string) ($_SERVER['HTTP_SEC_FETCH_DEST'] ?? '');
        return in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['GET', 'HEAD'], true)
            && in_array($mode, ['', 'navigate'], true)
            && in_array($dest, ['', 'document'], true)
            && strcasecmp((string) ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''), 'xmlhttprequest') !== 0
            && str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html');
    }

    // ── The pass ────────────────────────────────────────────────────────────

    private function cleared(Claims $claims): bool
    {
        $token = $_COOKIE[strtr($this->cookieName, '. ', '__')] ?? '';
        if (!is_string($token) || $token === '') {
            return false;
        }
        try {
            $pass = Jwt::verify($token, $this->jwks);
        } catch (JwksUnavailableException $e) {
            throw $e;
        } catch (Exception) {
            return false;
        }
        // Jwt::verify accepts a token without an expiry; a pass always has one.
        return isset($pass['exp'])
            && ($pass['iss'] ?? null) === $this->issuer
            && (string) ($pass['sid'] ?? '') === (string) $claims->get('sid', '')
            && (string) ($pass['sub'] ?? '') === $claims->subject()
            && in_array($this->serviceName, array_map('strval', (array) ($pass['apps'] ?? [])), true);
    }

    // ── The trip ────────────────────────────────────────────────────────────

    private function toLobby(string $url): ?Response
    {
        $counter = (int) Url::param($url, self::COUNTER_PARAM);
        if ($counter >= $this->maxRedirects) {
            $this->warn('loop', "lobby: $counter redirects without a pass for {$this->serviceName} "
                . '(is the pass cookie being stored?) — letting request through');
            return null;
        }
        if (!$this->reachable()) {
            $this->warn('unreachable', "lobby: not healthy at {$this->healthUrl} (down, or cannot decide) — letting request through");
            return null;
        }
        return Response::redirect($this->url . '/' . rawurlencode($this->serviceName) . '/enter?return_to='
            . urlencode(Url::with($url, self::COUNTER_PARAM, (string) ($counter + 1))))
            ->withHeader('Cache-Control', 'no-store');
    }

    /** Cached whichever way it came out: a lobby that is down costs one slow probe per interval, not one per visit. */
    private function reachable(): bool
    {
        $key = 'lobby_health ' . $this->healthUrl;
        $hit = $this->cache->get($key);
        if ($hit !== null) {
            return $hit[0] === true;
        }
        try {
            $up = ($this->healthCheck)() === true;
        } catch (\Throwable) {
            $up = false;
        }
        $this->cache->set($key, $up, $this->healthTtl);
        return $up;
    }

    private function probe(): bool
    {
        [$status] = Http::request('GET', $this->healthUrl, [], null, $this->healthTimeoutMs, $this->healthTimeoutMs);
        return $status >= 200 && $status < 300;
    }

    /** One line per reason per minute (across requests with cache_dir). */
    private function warn(string $reason, string $message): void
    {
        $key = 'lobby_warned ' . $this->url . ' ' . $this->serviceName . ' ' . $reason;
        if ($this->cache->get($key) !== null) {
            return;
        }
        $this->cache->set($key, true, self::LOG_INTERVAL);
        ($this->logger)('[solis-session] ' . $message);
    }
}
