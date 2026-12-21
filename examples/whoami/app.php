<?php

declare(strict_types=1);

namespace Solis\Examples\WhoAmI;

use Solis\Session\Response;
use Solis\Session\Session;

/**
 * solis-identity's "Who am I?" page as an application: identity, roles, the
 * token's expiry and key, branding, every verified claim, the other
 * application tokens in the browser (decoded, NOT verified) and identity's
 * navbar. /whoami.json gives the claims. Nobody signed in goes to sign in.
 *
 * @param string $identity identity's address as the browser sees it
 */
function handle(Session $session, string $identity): Response
{
    // Not signed in: the redirect to identity's sign-in (no guests here).
    $redirect = $session->handle();
    if ($redirect !== null) {
        return $redirect;
    }
    $claims = $session->claims()?->all() ?? [];
    $path   = (string) (parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');

    if ($path === '/whoami.json') {
        return Response::json(200, $claims, [['Cache-Control', 'private, no-store']]);
    }
    if ($path !== '/') {
        return Response::json(404, ['error' => 'not found']);
    }

    $token  = rawToken();
    $header = decode($token)[0] ?? [];
    $view   = [
        'claims'      => $claims,
        'service'     => (string) ($claims['application'] ?? ''),
        'tokenPrefix' => strlen($token) > 20 ? substr($token, 0, 20) . '…' : '',
        'kid'         => (string) ($header['kid'] ?? ''),
        'expires'     => isset($claims['exp']) ? gmdate('Y-m-d H:i \U\T\C', (int) $claims['exp']) : '',
        'expiresIn'   => isset($claims['exp']) ? duration((int) $claims['exp'] - time()) : '',
        'logo'        => logoUrl($claims['branding']['logo_url'] ?? '', $identity),
        'appTokens'   => appTokens($token),
        'navbar'      => $session->navbar(),
        'reauth'      => $session->logoutUrl() . '?return_to=' . rawurlencode(pageUrl()),
    ];
    ob_start();
    render($view);
    $response = Response::html(200, (string) ob_get_clean());
    return $response->withHeader('Cache-Control', 'private, no-store');
}

/** The token the session accepted: the cookie, else a Bearer header. */
function rawToken(): string
{
    $cookie = (string) ($_COOKIE[Session::COOKIE_NAME] ?? '');
    if ($cookie !== '') {
        return $cookie;
    }
    $auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    return preg_match('/\ABearer\s+(\S+)/i', $auth, $m) ? $m[1] : '';
}

/**
 * A JWT's header and claims, NOT verified: for display only.
 *
 * @return array{0:array<string,mixed>,1:array<string,mixed>}|null
 */
function decode(string $token): ?array
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }
    $segment = static function (string $s): mixed {
        $json = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        return $json === false ? null : json_decode($json, true);
    };
    $header = $segment($parts[0]);
    $claims = $segment($parts[1]);
    return is_array($header) && is_array($claims) ? [$header, $claims] : null;
}

/**
 * The other JWT cookies (applications' own tokens carry the profile-shaped
 * claims), decoded but not verified.
 *
 * @return list<array{cookie:string,application:string,claims:array<string,mixed>}>
 */
function appTokens(string $seen): array
{
    $out = [];
    foreach ($_COOKIE as $name => $value) {
        if ($name === Session::COOKIE_NAME || !is_string($value) || $value === $seen) {
            continue;
        }
        $decoded = decode($value);
        if ($decoded === null) {
            continue;
        }
        $claims = $decoded[1];
        $app    = (string) ($claims['application'] ?? implode(', ', (array) ($claims['aud'] ?? [])));
        $out[]  = ['cookie' => (string) $name, 'application' => $app, 'claims' => $claims];
    }
    usort($out, static fn (array $a, array $b): int => strcmp($a['cookie'], $b['cookie']));
    return $out;
}

/** identity's branding names its logo by path: resolve it against identity. */
function logoUrl(mixed $logo, string $identity): string
{
    $logo = is_string($logo) ? trim($logo) : '';
    if ($logo === '' || preg_match('#\Ahttps?://#i', $logo)) {
        return $logo;
    }
    return rtrim($identity, '/') . '/' . ltrim($logo, '/');
}

function pageUrl(): string
{
    $https  = ($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
    return ($https ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . ($_SERVER['REQUEST_URI'] ?? '/');
}

function duration(int $seconds): string
{
    if ($seconds <= 0) {
        return 'expired';
    }
    return sprintf('%dh%02dm', intdiv($seconds, 3600), intdiv($seconds % 3600, 60));
}

function h(mixed $v): string
{
    return htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Only a hex colour reaches a style attribute. */
function color(mixed $v): string
{
    return is_string($v) && preg_match('/\A#[0-9A-Fa-f]{3,8}\z/', $v) ? $v : 'transparent';
}

function pretty(array $data): string
{
    return (string) json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}

/** @param array<string,mixed> $v */
function render(array $v): void
{
    $c        = $v['claims'];
    $branding = is_array($c['branding'] ?? null) ? $c['branding'] : [];
    $appRoles = is_array($c['app_roles'] ?? null) ? $c['app_roles'] : [];
    require __DIR__ . '/page.php';
}
