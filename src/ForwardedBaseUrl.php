<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Links that follow the URL the client used: the counterpart of the Ruby
 * gem's Solis::Session::ForwardedBaseUrl.
 *
 * Behind Traefik one container serves several base URLs, such as
 * https://solis.libis.be/libis/car, https://libis.solis.be/car and
 * https://data.customer.org. Traefik strips the external prefix and passes
 * X-Forwarded-Prefix, -Host and -Proto. From a trusted proxy (by default
 * loopback and the private ranges, where Swarm overlay networks live) these
 * give the request's base URL; headers from any other address are ignored.
 * Without forwarded headers the base URL is the configured fallback (the
 * canonical URL), or null, which leaves the application's own base URL in
 * charge.
 *
 *   $fwd  = new ForwardedBaseUrl('https://solis.libis.be/libis/car');
 *   $base = $fwd->baseUrl();                      // from $_SERVER
 *   $link = ForwardedBaseUrl::join($base, 'ex/cars/1');
 */
final class ForwardedBaseUrl
{
    public const DEFAULT_TRUSTED_PROXIES = [
        '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7',
    ];

    private const HOST   = '/\A[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?\z/i';
    private const PREFIX = '/\A(\/[A-Za-z0-9._~-]+)*\z/';

    private ?string $fallback;

    /** @var array<int,string> */
    private array $trusted;

    /** @param array<int,string> $trustedProxies CIDRs */
    public function __construct(?string $fallback = null, array $trustedProxies = self::DEFAULT_TRUSTED_PROXIES)
    {
        $fallback = rtrim(trim((string) $fallback), '/');
        $this->fallback = $fallback === '' ? null : $fallback;
        $this->trusted  = array_values($trustedProxies);
    }

    /**
     * The request's base URL ("https://host/libis/car"), the fallback, or null.
     *
     * @param array<string,mixed>|null $server default $_SERVER
     */
    public function baseUrl(?array $server = null): ?string
    {
        return $this->resolve($server ?? $_SERVER)['base_url'];
    }

    /**
     * The forwarded path prefix ("/libis/car"), '' when none was forwarded.
     *
     * @param array<string,mixed>|null $server default $_SERVER
     */
    public function prefix(?array $server = null): string
    {
        return $this->resolve($server ?? $_SERVER)['prefix'];
    }

    /** "https://host/libis/car" + "ex/cars" => "https://host/libis/car/ex/cars" */
    public static function join(string $baseUrl, string $path): string
    {
        return rtrim($baseUrl, '/') . '/' . ltrim($path, '/');
    }

    /**
     * @param array<string,mixed> $server
     * @return array{base_url:?string, prefix:string}
     */
    private function resolve(array $server): array
    {
        $none = ['base_url' => $this->fallback, 'prefix' => ''];
        if (!$this->trustedAddress((string) ($server['REMOTE_ADDR'] ?? ''))) {
            return $none;
        }

        $prefix = rtrim((string) self::first($server['HTTP_X_FORWARDED_PREFIX'] ?? null), '/');
        $host   = self::first($server['HTTP_X_FORWARDED_HOST'] ?? null);
        $proto  = self::first($server['HTTP_X_FORWARDED_PROTO'] ?? null);
        $proto  = $proto === null ? null : strtolower($proto);
        if ($host === null && $prefix === '') {
            return $none;
        }

        if (!preg_match(self::PREFIX, $prefix)) {
            $prefix = '';
        }
        if ($host === null || !preg_match(self::HOST, $host)) {
            $host = isset($server['HTTP_HOST']) ? (string) $server['HTTP_HOST'] : null;
        }
        if (!in_array($proto, ['http', 'https'], true)) {
            $https = ($server['HTTPS'] ?? '') !== '' && ($server['HTTPS'] ?? 'off') !== 'off';
            $proto = $https ? 'https' : 'http';
        }
        if ($host === null || !preg_match(self::HOST, $host)) {
            return ['base_url' => $this->fallback, 'prefix' => $prefix];
        }
        return ['base_url' => $proto . '://' . $host . $prefix, 'prefix' => $prefix];
    }

    private static function first(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        $v = trim(explode(',', (string) $value)[0]);
        return $v === '' ? null : $v;
    }

    private function trustedAddress(string $address): bool
    {
        $ip = @inet_pton($address);
        if ($ip === false) {
            return false;
        }
        // An IPv4 peer on a dual-stack socket: ::ffff:a.b.c.d.
        if (strlen($ip) === 16 && str_starts_with($ip, str_repeat("\0", 10) . "\xff\xff")) {
            $ip = substr($ip, 12);
        }
        foreach ($this->trusted as $cidr) {
            if (self::inRange($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    private static function inRange(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $net = @inet_pton((string) $net);
        if ($net === false || strlen($net) !== strlen($ip)) {
            return false;
        }
        $bits = $bits === null ? strlen($ip) * 8 : (int) $bits;
        $bytes = intdiv($bits, 8);
        if (substr($ip, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($ip[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }
}
