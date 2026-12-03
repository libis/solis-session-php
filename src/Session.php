<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * PHP counterpart of the Ruby solis-session middleware. Validates the shared
 * `solis_session` RS256 JWT (from the cookie or a Bearer header) against
 * solis-identity's JWKS and exposes the claims. Where every app lives under
 * one registrable domain, the cookie is already present on each request —
 * this class only has to verify it, never mint anything.
 *
 * Typical use in a front controller / Grav plugin:
 *
 *   $session = Solis\Session\Session::fromIdentityBase('https://identity.example.com', [
 *       'service_name' => 'intranet',            // also requires aud to contain 'intranet'
 *       'cache_dir'    => sys_get_temp_dir(),
 *   ]);
 *   $claims = $session->authenticate();          // Claims or null
 *   if ($claims === null) {
 *       $session->requireLogin();                // 401 (XHR/JSON) or 302 to login
 *   }
 *   if (!$claims->hasAppRole('intranet', 'content-editor')) { http_response_code(403); }
 */
final class Session
{
    public const COOKIE_NAME = 'solis_session';

    private Jwks $jwks;
    private string $identityBase;
    private string $mountpoint;
    private ?string $serviceName;
    private int $leeway;

    /** @var callable(string):string|null */
    private $fetcher;

    private ?string $tenant;
    private bool $tokenExchange;
    private ?TokenExchange $exchange = null;
    private ?string $tokenUrl;

    private bool $accessState;
    private ?string $accessRequestUrl;
    private ?string $logoutUrl;

    private ?Claims $claims = null;
    private bool $evaluated = false;
    private ?string $token = null;
    /** @var array<string,mixed>|null */
    private ?array $access = null;
    private bool $accessEvaluated = false;

    /**
     * @param array{
     *   mountpoint?:string, service_name?:string, tenant?:string, jwks_ttl?:int,
     *   cache_dir?:string, leeway?:int, fetcher?:callable, jwks?:Jwks,
     *   token_exchange?:bool, token_url?:string, exchange?:TokenExchange,
     *   access_state?:bool, access_request_url?:string, logout_url?:string
     * } $options
     *
     * tenant:         the workspace this service is bound to; default the token's.
     * token_exchange: tokens of its own (an application whose token format in
     *                 identity is bearer or bff, e.g. a workspace's data API
     *                 project). A solis_session cookie that does not name this
     *                 service is verified as identity's session (signature,
     *                 expiry, typ "session") and traded at
     *                 POST /<tenant>/<service_name>/auth/token for this
     *                 service's own token; an `Authorization: ApiKey <key>`
     *                 header is traded the same way. A failed exchange is an
     *                 unauthenticated request. Needs service_name. Default false.
     * token_url:      overrides the derived token endpoint.
     * exchange:       a TokenExchange to use (default one built with cache_dir).
     * access_state:   signed in, but no access here. When true, a valid session
     *                 that does not name this service (no membership, no role,
     *                 or another workspace) is told apart from no session:
     *                 access() says why, and requireLogin()/requireRole()
     *                 answer 403 with a page or JSON instead of a login
     *                 redirect that would not help. Needs service_name.
     *                 Default false.
     * access_request_url: where a person asks for access, a template with
     *                 {tenant} {application} {reason} {email} {return_to}.
     * logout_url:     identity's logout, linked from the no-access page
     *                 (default <identityBase><mountpoint>/logout).
     */
    public function __construct(string $identityBase, array $options = [])
    {
        $this->identityBase = rtrim($identityBase, '/');
        // No mountpoint by default — solis-identity at the root of its own
        // host is the common case. Deployments that mount it under a path pass
        // e.g. 'mountpoint' => '_'. Normalised the same way as KvClient: an
        // empty value contributes nothing rather than a stray '/'.
        $mp = trim((string) ($options['mountpoint'] ?? ''), '/');
        $this->mountpoint = $mp === '' ? '' : '/' . $mp;
        $this->serviceName = $options['service_name'] ?? null;
        $this->leeway = (int) ($options['leeway'] ?? 60);
        $this->fetcher = $options['fetcher'] ?? null;
        $tenant = trim((string) ($options['tenant'] ?? ''));
        $this->tenant = $tenant === '' ? null : $tenant;
        $tokenUrl = trim((string) ($options['token_url'] ?? ''));
        $this->tokenUrl = $tokenUrl === '' ? null : $tokenUrl;
        $this->tokenExchange = ($options['token_exchange'] ?? false) === true && (string) $this->serviceName !== '';
        $this->accessState = ($options['access_state'] ?? false) === true && (string) $this->serviceName !== '';
        $requestUrl = trim((string) ($options['access_request_url'] ?? ''));
        $this->accessRequestUrl = $requestUrl === '' ? null : $requestUrl;
        $logoutUrl = trim((string) ($options['logout_url'] ?? ''));
        $this->logoutUrl = $logoutUrl === '' ? null : $logoutUrl;
        if (isset($options['exchange']) && $options['exchange'] instanceof TokenExchange) {
            $this->exchange = $options['exchange'];
        } elseif ($this->tokenExchange || isset($options['cache_dir'])) {
            $this->exchange = new TokenExchange(isset($options['cache_dir']) ? ['cache_dir' => (string) $options['cache_dir']] : []);
        }

        if (isset($options['jwks']) && $options['jwks'] instanceof Jwks) {
            $this->jwks = $options['jwks'];
        } else {
            $cacheFile = isset($options['cache_dir'])
                ? rtrim((string) $options['cache_dir'], '/') . '/solis_jwks_' . md5($this->jwksUrl()) . '.json'
                : null;
            $this->jwks = new Jwks($this->jwksUrl(), (int) ($options['jwks_ttl'] ?? 3600), $cacheFile, $this->fetcher);
        }
    }

    /** Convenience factory mirroring the option names above. */
    public static function fromIdentityBase(string $identityBase, array $options = []): self
    {
        return new self($identityBase, $options);
    }

    /**
     * Verifies the request's token and returns its Claims, or null when no
     * valid token is present. Never throws for the "not logged in" case —
     * verification failures are treated as "no session".
     */
    public function authenticate(): ?Claims
    {
        if ($this->evaluated) {
            return $this->claims;
        }
        $this->evaluated = true;
        $token   = $this->token = $this->extractToken();
        $payload = $token === null ? null : $this->verify($token, $this->serviceName);
        if ($payload === null && $this->tokenExchange) {
            $payload = $this->exchangedPayload($token);
        }
        return $this->claims = $payload === null ? null : new Claims($payload);
    }

    /**
     * A short-lived Bearer token for this service, traded for a SOLIS API key
     * (cached; across requests too with cache_dir). For calling other SOLIS
     * services as a machine identity. $tenant picks the workspace when the
     * session has no `tenant` of its own. Throws Exception on failure.
     */
    public function bearerTokenFor(string $apiKey, ?string $tenant = null): string
    {
        $url = $this->tokenUrl($tenant);
        if ($url === null) {
            throw new Exception('no token endpoint: configure service_name (and tenant) or token_url');
        }
        $this->exchange ??= new TokenExchange();
        return $this->exchange->forApiKey($apiKey, $url);
    }

    /**
     * This service's token URL for workspace $tenant: the configured token_url,
     * else /<tenant>/<service_name>/auth/token with the configured workspace,
     * else $tenant, else 'system'. Null without a service_name.
     */
    public function tokenUrl(?string $tenant = null): ?string
    {
        if ($this->tokenUrl !== null) {
            return $this->tokenUrl;
        }
        if ((string) $this->serviceName === '') {
            return null;
        }
        $slug = $this->tenant ?? (($tenant ?? '') !== '' ? $tenant : 'system');
        return $this->identityBase . $this->mountpoint . '/' . rawurlencode((string) $slug)
            . '/' . rawurlencode((string) $this->serviceName) . '/auth/token';
    }

    /** The workspace this service is bound to (option `tenant`), or null. */
    public function tenant(): ?string
    {
        return $this->tenant;
    }

    /**
     * Why a signed-in person cannot use this application, or null: an array
     * with reason (not_a_member / no_role / other_workspace), message, tenant,
     * application, session_tenant, sub, email and request_access_url. Null
     * unless built with 'access_state' => true.
     *
     * For a request without a usable token for this service it is computed
     * from identity's session (audience not checked); for an authenticated one
     * (a token_exchange project answers a non-member with a token without
     * roles) from its token, without blocking anything.
     *
     * @return array<string,mixed>|null
     */
    public function access(): ?array
    {
        if (!$this->accessState) {
            return null;
        }
        if ($this->accessEvaluated) {
            return $this->access;
        }
        $claims = $this->authenticate();
        $this->accessEvaluated = true;
        if ($claims !== null) {
            return $this->access = AccessState::forToken($claims->all(), $this->serviceName, $this->tenant,
                $this->accessRequestUrl, $this->currentUrl());
        }
        if ($this->token === null) {
            return $this->access = null;
        }
        return $this->access = AccessState::forSession($this->verify($this->token, null), $this->serviceName,
            $this->tenant, $this->accessRequestUrl, $this->currentUrl());
    }

    /** True when the person is signed in at identity but has no access here. */
    public function hasNoAccess(): bool
    {
        return $this->access() !== null;
    }

    /** identity's home: the launcher, listing the applications a person has. */
    public function launcherUrl(): string
    {
        return $this->identityBase . $this->mountpoint . '/';
    }

    /**
     * Answers 403 for a signed-in person without access: AccessState JSON for
     * XHR/JSON clients, else the page saying why, with the ways on. Does not
     * return unless $exit is false. Does nothing without an access state.
     */
    public function denyAccess(bool $exit = true): void
    {
        $state = $this->access();
        if ($state === null) {
            return;
        }
        http_response_code(403);
        if ($this->isXhrOrJson()) {
            header('Content-Type: application/json');
            echo AccessState::json($state);
        } else {
            header('Content-Type: text/html; charset=utf-8');
            echo AccessState::html($state, $this->launcherUrl(),
                $this->logoutUrl ?? $this->identityBase . $this->mountpoint . '/logout');
        }
        if ($exit) {
            exit;
        }
    }

    /** True when a valid session is present. */
    public function isAuthenticated(): bool
    {
        return $this->authenticate() !== null;
    }

    public function claims(): ?Claims
    {
        return $this->authenticate();
    }

    /**
     * Ends the request for an unauthenticated caller the way the Ruby
     * middleware does: 401 JSON for XHR/JSON clients, else a 302 redirect to
     * the tenant login with return_to set to the current URL. Does not return
     * unless $exit is false (useful in tests).
     */
    public function requireLogin(?string $tenant = null, bool $exit = true): void
    {
        // Signed in already (access_state): a login would not help.
        if ($this->authenticate() === null && $this->access() !== null) {
            $this->denyAccess($exit);
            return;
        }
        if ($this->isXhrOrJson()) {
            http_response_code(401);
            header('Content-Type: application/json');
            echo '{"error":"Unauthorized"}';
        } else {
            http_response_code(302);
            header('Location: ' . $this->loginUrl($tenant));
        }
        if ($exit) {
            exit;
        }
    }

    /**
     * Requires the session to hold at least one of $roles (tenant roles);
     * super_admin always passes. Sends 401 (no session) or 403 (insufficient)
     * and stops, unless $exit is false.
     */
    public function requireRole(array $roles, bool $exit = true): bool
    {
        $claims = $this->authenticate();
        if ($claims === null) {
            $this->requireLogin(null, $exit);
            return false;
        }
        if ($claims->isSuperAdmin()) {
            return true;
        }
        foreach ($roles as $role) {
            if ($claims->hasRole((string) $role)) {
                return true;
            }
        }
        http_response_code(403);
        if ($exit) {
            exit;
        }
        return false;
    }

    /**
     * The login URL to redirect an unauthenticated browser to. Uses the tenant
     * from the (expired) claims when available, else $tenant, else 'system'.
     * return_to is the current absolute URL so the user lands back here.
     */
    public function loginUrl(?string $tenant = null): string
    {
        $slug = $tenant ?: ($this->claims?->tenant() ?: 'system');
        $returnTo = $this->currentUrl();
        return $this->identityBase . $this->mountpoint . '/' . rawurlencode($slug) . '/login'
            . '?return_to=' . rawurlencode($returnTo);
    }

    /**
     * The guest role solis-identity advertises for this service in its OIDC
     * discovery document (app_guest_roles[service_name]). Returns null when the
     * service requires login or identity is unreachable — matching the Ruby
     * middleware's fail-open-to-no-guest behavior.
     */
    public function guestRole(): ?string
    {
        if ($this->serviceName === null) {
            return null;
        }
        try {
            $body = $this->fetch($this->identityBase . $this->mountpoint . '/.well-known/openid-configuration');
            $doc = json_decode($body, true);
            $role = $doc['app_guest_roles'][$this->serviceName] ?? null;
            $role = is_string($role) ? trim($role) : '';
            return $role === '' ? null : $role;
        } catch (\Throwable) {
            return null;
        }
    }

    // ── Internals ───────────────────────────────────────────────────────────

    /** @return array<string,mixed>|null the verified payload, or null */
    private function verify(string $token, ?string $audience): ?array
    {
        try {
            // With service_name set, the token must name this service in `aud`,
            // exactly as the Ruby middleware requires — otherwise a token issued
            // for any other application would be accepted here.
            return Jwt::verify($token, $this->jwks, $this->leeway, null, $audience);
        } catch (Exception) {
            return null;
        }
    }

    /**
     * This service's own token for the request, verified, or null: the
     * session cookie traded at identity, or an `ApiKey` header traded the same
     * way. Never throws; a refusal is logged and counts as no token.
     *
     * @return array<string,mixed>|null
     */
    private function exchangedPayload(?string $token): ?array
    {
        $auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
        if (preg_match('/\AApiKey\s+(\S+)\z/i', $auth, $m)) {
            try {
                $own = $this->verify($this->bearerTokenFor($m[1]), $this->serviceName);
                if ($own !== null) {
                    return $own;
                }
            } catch (Exception $e) {
                // A key identity refuses is no reason to ignore a valid session
                // sent along (a stray header): the session cookie is next.
                error_log('[solis-session] token exchange refused: ' . $e->getMessage());
            }
        }
        $cookie = (string) ($_COOKIE[self::COOKIE_NAME] ?? '');
        if ($cookie === '' || $cookie !== $token) {
            return null;
        }
        $session = $this->verify($cookie, null);
        if ($session === null || ($session['typ'] ?? null) !== 'session') {
            return null;
        }
        $url = $this->tokenUrl(isset($session['tenant']) ? (string) $session['tenant'] : null);
        if ($url === null || $this->exchange === null) {
            return null;
        }
        try {
            return $this->verify($this->exchange->forSession($cookie, $session, $url), $this->serviceName);
        } catch (Exception $e) {
            error_log('[solis-session] token exchange refused: ' . $e->getMessage());
            return null;
        }
    }

    private function extractToken(): ?string
    {
        if (!empty($_COOKIE[self::COOKIE_NAME])) {
            return (string) $_COOKIE[self::COOKIE_NAME];
        }
        $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if (preg_match('/\ABearer\s+(.+)\z/i', (string) $auth, $m)) {
            return trim($m[1]);
        }
        return null;
    }

    private function jwksUrl(): string
    {
        return $this->identityBase . $this->mountpoint . '/.well-known/jwks.json';
    }

    private function isXhrOrJson(): bool
    {
        $xrw = strtolower((string) ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''));
        if ($xrw === 'xmlhttprequest') {
            return true;
        }
        $accept = (string) ($_SERVER['HTTP_ACCEPT'] ?? '');
        return str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    }

    private function currentUrl(): string
    {
        $https = (($_SERVER['HTTPS'] ?? '') !== '' && ($_SERVER['HTTPS'] ?? 'off') !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
        $scheme = $https ? 'https' : 'http';
        $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        return $scheme . '://' . $host . $uri;
    }

    private function fetch(string $url): string
    {
        if ($this->fetcher !== null) {
            return ($this->fetcher)($url);
        }
        // Short, so an unreachable identity does not stall the page.
        $ctx = stream_context_create(['http' => ['timeout' => 5], 'https' => ['timeout' => 5]]);
        $body = @file_get_contents($url, false, $ctx);
        if ($body === false) {
            throw new Exception('Unable to fetch ' . $url);
        }
        return $body;
    }
}
