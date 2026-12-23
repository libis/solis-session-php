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

    /** One-time code and redirect counter of identity's handoff (Auth::HANDOFF_*). */
    public const CODE_PARAM    = '_code';
    public const COUNTER_PARAM = '_counter';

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
    private bool $fromCookie = false;
    /** The app cookie held a token that still holds. */
    private bool $ownToken = false;

    private string $publicIdentity;
    private string $cookieName;
    private bool $anonymous;
    private bool $bearerOnly;
    private string|bool|null $defaultAppRole;
    private ?string $guest = null;
    private bool $guestEvaluated = false;
    /** @var string[] */
    private array $skipPaths;
    private bool $halt401;
    private bool $accessPage;
    private bool $debug;
    private int $maxRedirects;
    private ?string $loginUrlOption;
    private ?string $navbarUrlOption;

    private bool $codeHandoff;
    private ?string $exchangeUrl;
    private ?string $clientSecret;
    private ?string $cookieDomain;
    private bool|string $cookieSecure;
    private bool $cookieHttpOnly;
    private string $cookieSameSite;
    private int $cookieMaxAge;

    private ?string $appCookie;
    private int $appCookieMaxAge;
    private ?string $cookiePath;
    private ?string $publicUrl;
    private string $signInPath;
    private string $signOutPath;

    private ?LobbyGate $lobby;
    private SmallCache $cache;
    private ?WithdrawnSessions $withdrawn = null;
    private string $opaUrl;
    private string $policyFail;
    private int $policyTimeoutMs;
    private ?PolicyClient $policy = null;

    /** @var callable(string,string,array<int,string>,?string,int):array{0:int,1:string,2:array<string,string>} */
    private $http;

    /**
     * @param array{
     *   mountpoint?:string, service_name?:string, tenant?:string, jwks_ttl?:int,
     *   cache_dir?:string, leeway?:int, fetcher?:callable, jwks?:Jwks, withdrawn?:WithdrawnSessions,
     *   token_exchange?:bool, token_url?:string, exchange?:TokenExchange,
     *   access_state?:bool, access_request_url?:string, logout_url?:string,
     *   lobby?:array<string,mixed>, anonymous?:bool, bearer_only?:bool,
     *   identity_public_url?:string, default_app_role?:string|bool|null,
     *   skip_paths?:array<int,string>, on_failure?:string, access_page?:bool,
     *   debug?:bool, max_redirects?:int, login_url?:string, navbar_url?:string,
     *   cookie_name?:string, cookie_domain?:string, cookie_secure?:bool|string,
     *   cookie_http_only?:bool, cookie_samesite?:string, cookie_max_age?:int,
     *   code_handoff?:bool, exchange_url?:string, client_secret?:string,
     *   app_cookie?:string, app_cookie_max_age?:int, cookie_path?:string,
     *   public_url?:string, sign_in_path?:string, sign_out_path?:string,
     *   opa_url?:string, policy_fail?:string, policy_timeout_ms?:int,
     *   http?:callable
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
     *
     * lobby:          sends a browser through solis-lobby once per session:
     *                 ['url' => …, 'issuer' => …], see LobbyGate. Needs service_name.
     * anonymous:      the open lane of a data endpoint: no token is nobody
     *                 (no role, isAnonymous() true), never a redirect or 403;
     *                 an Authorization header that does not hold is a 401.
     * bearer_only:    only `Authorization: Bearer`: cookies are never read, an
     *                 ApiKey is a 401 naming the token route. Turns off
     *                 app_cookie, code_handoff and token_exchange.
     * identity_public_url: identity as browsers and callers reach it, when
     *                 $identityBase is an internal address.
     * default_app_role: guests are let in with this role; true takes the role
     *                 identity advertises for this service (kept 5 minutes
     *                 with cache_dir). Default none: sign in. Ignored with anonymous.
     * skip_paths:     path prefixes handle() leaves alone.
     * on_failure:     'redirect' (default) or 'halt_401'.
     * access_page:    false: handle() lets a person without access through
     *                 unauthenticated, for the application to answer.
     * code_handoff:   the cross-domain sign-in: trade identity's one-time
     *                 `_code` for a token kept in cookie_name on this host
     *                 (default true when exchange_url is given). client_secret
     *                 goes along; max_redirects (5) bounds the loop.
     * app_cookie:     sign in at the application itself: its own token in this
     *                 cookie, scoped to the path of public_url, with
     *                 sign_in_path (/_login) and sign_out_path (/_logout).
     *                 Needs service_name and tenant.
     * debug:          log why a request was not authenticated (or the
     *                 environment's SOLIS_SESSION_DEBUG=1).
     * opa_url, policy_fail, policy_timeout_ms: for policy() and authorize().
     * http:           test seam, as BearerClient's.
     *
     * Everything from `skip_paths` on takes effect in handle() / protect().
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
        $this->bearerOnly    = ($options['bearer_only'] ?? false) === true;
        $this->tokenExchange = ($options['token_exchange'] ?? false) === true && (string) $this->serviceName !== ''
            && !$this->bearerOnly;
        $this->accessState = ($options['access_state'] ?? false) === true && (string) $this->serviceName !== '';
        $requestUrl = trim((string) ($options['access_request_url'] ?? ''));
        $this->accessRequestUrl = $requestUrl === '' ? null : $requestUrl;
        $logoutUrl = trim((string) ($options['logout_url'] ?? ''));
        $this->logoutUrl = $logoutUrl === '' ? null : $logoutUrl;
        $this->configure($options);
        if (isset($options['exchange']) && $options['exchange'] instanceof TokenExchange) {
            $this->exchange = $options['exchange'];
        } elseif ($this->tokenExchange || isset($options['cache_dir'])) {
            $this->exchange = new TokenExchange(['cookie_name' => $this->cookieName]
                + (isset($options['cache_dir']) ? ['cache_dir' => (string) $options['cache_dir']] : []));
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

    /** @param array<string,mixed> $options the options of handle() and its parts */
    private function configure(array $options): void
    {
        $text = static function (string $key) use ($options): ?string {
            $value = trim((string) ($options[$key] ?? ''));
            return $value === '' ? null : $value;
        };
        $cacheDir = $text('cache_dir');

        $this->publicIdentity = rtrim($text('identity_public_url') ?? $this->identityBase . $this->mountpoint, '/');
        $this->cookieName     = $text('cookie_name') ?? self::COOKIE_NAME;
        $this->anonymous      = ($options['anonymous'] ?? false) === true;
        $this->defaultAppRole = $options['default_app_role'] ?? null;
        $this->skipPaths      = array_values((array) ($options['skip_paths'] ?? []));
        $this->halt401        = ($options['on_failure'] ?? 'redirect') === 'halt_401';
        $this->accessPage     = ($options['access_page'] ?? true) !== false;
        $this->debug          = ($options['debug'] ?? false) === true
            || in_array(strtolower((string) getenv('SOLIS_SESSION_DEBUG')), ['1', 'true', 'yes', 'on'], true);
        $this->maxRedirects    = (int) ($options['max_redirects'] ?? 5);
        $this->loginUrlOption  = $text('login_url');
        $this->navbarUrlOption = $text('navbar_url');
        $this->publicUrl       = $text('public_url') === null ? null : rtrim((string) $text('public_url'), '/');

        $this->exchangeUrl    = $text('exchange_url');
        $this->codeHandoff    = !$this->bearerOnly && (($options['code_handoff'] ?? false) === true || $this->exchangeUrl !== null);
        $this->clientSecret   = $text('client_secret');
        $this->cookieDomain   = $text('cookie_domain');
        $this->cookieSecure   = $options['cookie_secure'] ?? 'auto';
        $this->cookieHttpOnly = ($options['cookie_http_only'] ?? true) !== false;
        $this->cookieSameSite = $text('cookie_samesite') ?? 'Lax';
        $this->cookieMaxAge   = (int) ($options['cookie_max_age'] ?? 900);

        $this->appCookie       = $this->bearerOnly ? null : $text('app_cookie');
        $this->appCookieMaxAge = (int) ($options['app_cookie_max_age'] ?? 8 * 3600);
        $this->signInPath      = $text('sign_in_path') ?? '/_login';
        $this->signOutPath     = $text('sign_out_path') ?? '/_logout';
        $this->cookiePath      = $text('cookie_path') ?? ($this->publicUrl === null ? null
            : rtrim((string) parse_url($this->publicUrl, PHP_URL_PATH), '/') . '/');
        if ($this->appCookie !== null) {
            if ((string) $this->serviceName === '' || $this->tenant === null) {
                throw new \InvalidArgumentException('app_cookie needs service_name and tenant');
            }
            $this->codeHandoff = true;
        }

        $this->opaUrl          = $text('opa_url') ?? 'http://opa:8181';
        $this->policyFail      = $text('policy_fail') ?? 'closed';
        $this->policyTimeoutMs = (int) ($options['policy_timeout_ms'] ?? PolicyClient::DEFAULT_TIMEOUT_MS);
        $this->http            = $options['http'] ?? Http::request(...);
        $this->cache           = new SmallCache($cacheDir);
        if (($options['withdrawn'] ?? null) instanceof WithdrawnSessions) {
            $this->withdrawn = $options['withdrawn'];
        } elseif (!isset($options['jwks'])) {
            $this->withdrawn = WithdrawnSessions::beside($this->jwksUrl(), $this->cache, $this->fetcher);
        }
        $this->lobby           = LobbyGate::build($options['lobby'] ?? null, $this->serviceName, $cacheDir);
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
        $payload = null;
        if ($this->appCookie !== null && ($own = $this->cookie($this->appCookie)) !== '') {
            $payload        = $this->verify($own, $this->serviceName);
            $this->ownToken = $payload !== null;
        }
        $this->fromCookie = $this->ownToken || ($token !== null && $token === $this->cookie($this->cookieName));
        $payload ??= $token === null ? null : $this->verify($token, $this->serviceName);
        if ($payload === null && $this->tokenExchange) {
            $payload = $this->exchangedPayload($token);
        }
        if ($payload === null && $this->debug) {
            $this->logUnauthenticated($token);
        }
        return $this->claims = $payload === null ? null : new Claims($this->withRolesHere($payload));
    }

    /**
     * A token's roles are those of its own workspace. On a service of another
     * one (option `tenant`) only super_admin, which is held everywhere, is
     * kept; a token that names no workspace is none of this one either. The
     * caller stays signed in, without a role.
     *
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    private function withRolesHere(array $payload): array
    {
        if ($this->tenant === null || (string) ($payload['tenant'] ?? '') === $this->tenant) {
            return $payload;
        }
        $payload['roles']     = array_values(array_intersect((array) ($payload['roles'] ?? []), ['super_admin']));
        $payload['app_roles'] = [];
        return $payload;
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
        $this->exchange ??= new TokenExchange(['cookie_name' => $this->cookieName]);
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
                $this->accessRequestUrl, $this->requestUrl());
        }
        if ($this->token === null) {
            return $this->access = null;
        }
        return $this->access = AccessState::forSession($this->verify($this->token, null), $this->serviceName,
            $this->tenant, $this->accessRequestUrl, $this->requestUrl());
    }

    /** True when the person is signed in at identity but has no access here. */
    public function hasNoAccess(): bool
    {
        return $this->access() !== null;
    }

    /** identity's home: the launcher, listing the applications a person has. */
    public function launcherUrl(): string
    {
        return $this->publicIdentity . '/';
    }

    /**
     * Answers 403 for a signed-in person without access: AccessState JSON for
     * XHR/JSON clients, else the page saying why, with the ways on. Does not
     * return unless $exit is false. Does nothing without an access state.
     */
    public function denyAccess(bool $exit = true): void
    {
        $state = $this->access();
        if ($state !== null) {
            $this->finish($this->accessResponse($state), $exit);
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
        $access = $this->authenticate() === null ? $this->access() : null;
        $this->finish($access === null ? $this->loginResponse($tenant) : $this->accessResponse($access), $exit);
    }

    /**
     * Requires at least one of $roles on THIS service. Sends 401 JSON (no
     * session; the no-access answer when signed in elsewhere) or 403 and stops, unless $exit is false. Unlike requireRole(),
     * a super_admin gets no exception: an application's roles are its own.
     *
     * @param string[] $roles
     */
    public function requireAppRole(array $roles, bool $exit = true): bool
    {
        if ($this->authenticate() === null) {
            $this->unauthorizedOrNoAccess($exit);
            return false;
        }
        if ($this->hasAppRole(...$roles)) {
            return true;
        }
        $this->finish(Response::json(403, ['error' => 'Forbidden']), $exit);
        return false;
    }

    /**
     * Nobody signed in at a role check, as the Ruby require_role! and
     * require_app_role!: the no-access answer when access_state says the
     * person is signed in elsewhere, else 401 {"error":"Unauthorized"}.
     */
    private function unauthorizedOrNoAccess(bool $exit): void
    {
        $access = $this->access();
        $this->finish($access !== null ? $this->accessResponse($access)
            : Response::json(401, ['error' => 'Unauthorized']), $exit);
    }

    /**
     * Sends a browser through the lobby when it has no pass for this session
     * (option `lobby`); does nothing otherwise, or when nobody is signed in.
     * protect() includes this.
     */
    public function requireLobby(bool $exit = true): void
    {
        $response = $this->lobbyResponse();
        if ($response !== null) {
            $this->finish($response, $exit);
        }
    }

    /**
     * Requires the session to hold at least one of $roles (tenant roles).
     * Sends 401 JSON (no session; the no-access answer when signed in
     * elsewhere) or 403 (insufficient) and stops, unless $exit is false.
     */
    public function requireRole(array $roles, bool $exit = true): bool
    {
        $claims = $this->authenticate();
        if ($claims === null) {
            $this->unauthorizedOrNoAccess($exit);
            return false;
        }
        // No super_admin bypass, as in the Ruby require_role!: name the role.
        foreach ($roles as $role) {
            if ($claims->hasRole((string) $role)) {
                return true;
            }
        }
        // The same answer as requireAppRole() and the Ruby require_role!.
        $this->finish(Response::json(403, ['error' => 'Forbidden']), $exit);
        return false;
    }

    // ── The whole request, as the Ruby middleware and the Nuxt module do it ──

    /**
     * Decides the request: the Response to send instead of the page, or null
     * to go on. Signed in: through the lobby (option `lobby`). Not signed in:
     * let through (`anonymous`, `default_app_role`), or 401, 403 or the login.
     * Also does the sign-in handoffs (`code_handoff`, `app_cookie`).
     */
    public function handle(): ?Response
    {
        $path = $this->path();
        foreach ($this->skipPaths as $prefix) {
            if (str_starts_with($path, $prefix) && Url::isPlainPath($path)) {
                return null;
            }
        }
        if ($this->appCookie !== null && $path === $this->signOutPath) {
            return Response::redirect($this->nextUrl())->withHeader('Set-Cookie', $this->clearAppCookie());
        }

        $claims = $this->authenticate();
        if ($this->bearerOnly && preg_match('/\AApiKey\s+\S/i', $this->authorization())) {
            return $this->refusedApiKey();
        }
        $code = $this->codeHandoff ? (string) Url::param($this->requestUrl(), self::CODE_PARAM) : '';
        if ($this->appCookie !== null && $path === $this->signInPath) {
            if ($this->ownToken) {
                return Response::redirect($this->nextUrl());
            }
            return $code !== '' ? $this->exchangeCode($code) : $this->loginRedirect();
        }
        if ($claims === null && $this->appCookie !== null && $code === ''
            && $this->cookie($this->appCookie) !== '' && $this->isPageRequest()) {
            // The application's token ran out: renew it through identity, the
            // stale cookie dropped so Back is a guest rather than a loop.
            return $this->loginRedirect()->withHeader('Set-Cookie', $this->clearAppCookie());
        }
        if ($claims !== null) {
            return $this->lobbyResponse();
        }
        if ($code !== '') {
            return $this->exchangeCode($code);
        }
        if ($this->anonymous) {
            return preg_match('/\A(Bearer|ApiKey)\s+\S/i', $this->authorization()) ? $this->refusedCredential() : null;
        }
        if ($this->guestAppRole() !== null) {
            return null;
        }
        $access = $this->access();
        if ($access !== null) {
            return $this->accessPage ? $this->accessResponse($access) : null;
        }
        return $this->loginResponse();
    }

    /** handle(), and its answer sent. Returns only when the request goes on (or $exit is false). */
    public function protect(bool $exit = true): ?Claims
    {
        $response = $this->handle();
        if ($response !== null) {
            $this->finish($response, $exit);
        }
        return $this->claims();
    }

    /** The trip through the lobby this request must make first, or null. */
    public function lobbyResponse(): ?Response
    {
        $claims = $this->lobby === null ? null : $this->authenticate();
        return $claims === null ? null : $this->lobby->responseFor($claims, $this->requestUrl(), $this->fromCookie);
    }

    /** True for a request let through as nobody (option `anonymous`). */
    public function isAnonymous(): bool
    {
        return $this->anonymous && $this->authenticate() === null;
    }

    /** True for a request let in with the guest role (option `default_app_role`). */
    public function isGuest(): bool
    {
        return $this->guestAppRole() !== null && $this->authenticate() === null;
    }

    /** @return string[] the caller's roles on this service: the token's, or the guest role */
    public function appRoles(): array
    {
        $claims = $this->authenticate();
        if ($claims !== null) {
            return $claims->appRoles((string) $this->serviceName);
        }
        $guest = $this->guestAppRole();
        return $guest === null ? [] : [$guest];
    }

    public function hasAppRole(string ...$roles): bool
    {
        return array_intersect($roles, $this->appRoles()) !== [];
    }

    /** The policy client for this service. It fails closed, unlike the lobby. */
    public function policy(): PolicyClient
    {
        return $this->policy ??= new PolicyClient($this->opaUrl, [
            'fail' => $this->policyFail, 'timeout_ms' => $this->policyTimeoutMs,
            'service_name' => $this->serviceName, 'tenant' => $this->tenant,
        ]);
    }

    /**
     * Asks policy about this request; use it when you need the filters or fields.
     *
     * @param array<string,mixed> $resource
     * @param array<string,mixed> $context
     */
    public function policyDecision(string $action, array $resource = [], array $context = [], bool $listing = false): Decision
    {
        $claims = $this->authenticate();
        return $claims !== null
            ? $this->policy()->authorize($claims, $action, $resource, $context, $listing)
            : $this->policy()->authorizeGuest($this->guestAppRole() ?? '', $this->tenant ?? '', $action, $resource, $context, $listing);
    }

    /**
     * 403 unless policy allows. Not a 401 for a guest: policy decides whether
     * being one is enough. With $exit false the caller must check allow().
     *
     * @param array<string,mixed> $resource
     * @param array<string,mixed> $context
     */
    public function authorize(string $action, array $resource = [], array $context = [], bool $exit = true): Decision
    {
        $decision = $this->policyDecision($action, $resource, $context);
        if (!$decision->allow()) {
            $this->finish(Response::json(403, ['error' => 'Forbidden', 'reason' => $decision->reason(),
                'layers' => $decision->denyLayers()]), $exit);
        }
        return $decision;
    }

    public function logoutUrl(): string
    {
        return $this->logoutUrl ?? $this->publicIdentity . '/logout';
    }

    /**
     * Forgets this service's cookies and goes to identity's logout. The cookie
     * holds a token that stays valid until it expires, so it has to go too.
     */
    public function logout(bool $exit = true): void
    {
        $response = Response::redirect($this->logoutUrl())
            ->withHeader('Set-Cookie', $this->buildCookie($this->cookieName, '', 0, '/'));
        if ($this->appCookie !== null) {
            $response = $response->withHeader('Set-Cookie', $this->clearAppCookie());
        }
        $this->finish($response, $exit);
    }

    /** Where this application signs a person in itself (option `app_cookie`), or null. */
    public function signInUrl(): ?string
    {
        return $this->appCookie === null ? null : $this->publicBase() . $this->signInPath;
    }

    public function signOutUrl(): ?string
    {
        return $this->appCookie === null ? null : $this->publicBase() . $this->signOutPath;
    }

    /** identity's navbar fragment for this request's workspace. */
    public function navbarUrl(): string
    {
        return $this->navbarUrlOption ?? $this->identityBase . $this->mountpoint . '/'
            . rawurlencode($this->tenant ?? ($this->authenticate()?->tenant() ?: 'system')) . '/navbar';
    }

    /**
     * identity's navbar as HTML to print in the page, fetched here with the
     * person's session; '' when identity does not answer.
     */
    public function navbar(?string $homeUrl = null, ?string $returnTo = null): string
    {
        $url = Url::with($this->navbarUrl(), 'home_url', $homeUrl ?? $this->publicBase() . '/');
        $url = Url::with($url, 'return_to', $returnTo ?? $this->requestUrl());
        $headers = ['Accept: text/html'];
        $cookie  = $this->bearerOnly ? '' : $this->cookie($this->cookieName);
        if ($cookie !== '') {
            // identity reads ITS cookie name, whatever this service's is called.
            $headers[] = 'Cookie: ' . self::COOKIE_NAME . '=' . rawurlencode($cookie);
        }
        try {
            [$status, $body] = ($this->http)('GET', $url, $headers, null, 3000);
        } catch (\Throwable $e) {
            error_log('[solis-session] navbar unavailable: ' . $e->getMessage());
            return '';
        }
        return $status === 200 ? $body : '';
    }

    /**
     * The login URL to redirect an unauthenticated browser to. Uses the tenant
     * given, else the configured one, else the claims', else 'system'; or the
     * option login_url. return_to is the current URL so the user lands back here.
     */
    public function loginUrl(?string $tenant = null): string
    {
        // Without `_code` (identity mints a fresh one), with `_counter` (it bounds the loop).
        return $this->loginBase($tenant) . '?return_to=' . rawurlencode(Url::without($this->requestUrl(), self::CODE_PARAM));
    }

    private function loginBase(?string $tenant = null): string
    {
        if ($this->loginUrlOption !== null && ($tenant ?? '') === '') {
            return $this->loginUrlOption;
        }
        return $this->publicIdentity . $this->workspacePath($tenant) . '/login';
    }

    /** /<workspace>, and /<service> where the sign-in is the application's own (a code is minted for one). */
    private function workspacePath(?string $tenant): string
    {
        $slug = $tenant ?: ($this->tenant ?? ($this->claims?->tenant() ?: 'system'));
        return '/' . rawurlencode($slug)
            . ($this->codeHandoff && (string) $this->serviceName !== '' ? '/' . rawurlencode((string) $this->serviceName) : '');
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

    private function finish(Response $response, bool $exit): void
    {
        $response->send();
        if ($exit) {
            exit;
        }
    }

    /** The guest role this service lets people in with, or null. */
    private function guestAppRole(): ?string
    {
        if ($this->guestEvaluated) {
            return $this->guest;
        }
        $this->guestEvaluated = true;
        if ($this->anonymous || (string) $this->serviceName === '') {
            return $this->guest = null;
        }
        if ($this->defaultAppRole !== true) {
            $role = trim((string) $this->defaultAppRole);
            return $this->guest = $role === '' ? null : $role;
        }
        $key = 'guest_role ' . $this->jwksUrl() . ' ' . $this->serviceName;
        $hit = $this->cache->get($key);
        if ($hit === null) {
            $hit = [$this->guestRole()];
            $this->cache->set($key, $hit[0], 300);
        }
        return $this->guest = $hit[0];
    }

    // ── Answers ─────────────────────────────────────────────────────────────

    /** Not signed in: 401 for XHR/JSON clients (and on_failure halt_401), else the login. */
    private function loginResponse(?string $tenant = null): Response
    {
        return $this->halt401 || $this->isXhrOrJson()
            ? Response::json(401, ['error' => 'Unauthorized']) : $this->loginRedirect($tenant);
    }

    private function loginRedirect(?string $tenant = null): Response
    {
        $counter = (int) Url::param($this->requestUrl(), self::COUNTER_PARAM);
        if ($counter >= $this->maxRedirects) {
            return Response::html(508, '<!doctype html><meta charset="utf-8"><title>Login loop detected</title>'
                . '<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">'
                . '<h1>Authentication loop detected</h1><p>The sign-in redirect bounced ' . $counter
                . ' times without establishing a session for <strong>'
                . htmlspecialchars((string) $this->serviceName, ENT_QUOTES) . '</strong>. Clear cookies for this site '
                . 'and try again; if it persists, contact support.</p></body>');
        }
        return Response::redirect($this->loginUrl($tenant));
    }

    /** @param array<string,mixed> $state */
    private function accessResponse(array $state): Response
    {
        return $this->halt401 || $this->isXhrOrJson()
            ? new Response(403, [['Content-Type', 'application/json']], AccessState::json($state))
            : Response::html(403, AccessState::html($state, $this->launcherUrl(), $this->logoutUrl()));
    }

    /** An API key is not a credential here: it is traded at identity first. */
    private function refusedApiKey(): Response
    {
        $url = $this->publicTokenUrl();
        return Response::json(401, [
            'error'     => 'Unauthorized',
            'token_url' => $url,
            'message'   => 'an API key is not taken here: trade it at ' . ($url ?? "identity's token route")
                . ' (POST, Authorization: ApiKey <key>) and send Authorization: Bearer <token>; send none to read what anyone may',
        ], [['WWW-Authenticate', 'Bearer error="invalid_request"']]);
    }

    /** The open lane needs no credential; one that was sent and does not hold is said as such. */
    private function refusedCredential(): Response
    {
        return Response::json(401, ['error' => 'Unauthorized']
            + ($this->bearerOnly ? ['token_url' => $this->publicTokenUrl()] : [])
            + ['message' => 'the Authorization header holds no valid token for this application; send none to read what anyone may'],
            [['WWW-Authenticate', 'Bearer error="invalid_token"']]);
    }

    /** tokenUrl() as callers reach identity (identity_public_url). */
    private function publicTokenUrl(): ?string
    {
        $url  = $this->tokenUrl();
        $base = $this->identityBase . $this->mountpoint;
        return $url !== null && str_starts_with($url, $base . '/') ? $this->publicIdentity . substr($url, strlen($base)) : $url;
    }

    // ── Signing in here: the one-time code, and the app cookie ──────────────

    /** Trades the code for a token, keeps it in a cookie, and goes to the same URL without the code. */
    private function exchangeCode(string $code): Response
    {
        $got = $this->redeem($code);
        if ($got === null) {
            return $this->loginRedirect();
        }
        $cookie = $this->appCookie === null
            ? $this->buildCookie($this->cookieName, $got[0], $got[1], '/')
            : $this->buildCookie($this->appCookie, $got[0], $this->appCookieMaxAge, $this->appCookiePath());
        return Response::redirect(Url::without($this->requestUrl(), self::CODE_PARAM, self::COUNTER_PARAM))
            ->withHeader('Set-Cookie', $cookie);
    }

    /** @return array{0:string,1:int}|null token and seconds it lasts */
    private function redeem(string $code): ?array
    {
        // The code goes in a header.
        if (!preg_match('/\A[\x21-\x7e]+\z/', $code)) {
            return null;
        }
        $url = $this->exchangeUrl ?? ($this->loginUrlOption !== null && $this->appCookie === null
            ? (string) preg_replace('#/login/?\z#', '/auth/exchange', $this->loginUrlOption)
            : $this->identityBase . $this->mountpoint . $this->workspacePath(null) . '/auth/exchange');
        $headers = ['Authorization: Code ' . $code, 'Accept: application/json'];
        if ($this->clientSecret !== null) {
            $headers[] = 'X-Client-Secret: ' . $this->clientSecret;
        }
        try {
            [$status, $body] = ($this->http)('POST', $url, $headers, null, 5000);
        } catch (\Throwable $e) {
            error_log('[solis-session] code exchange failed: ' . $e->getMessage());
            return null;
        }
        if ($status < 200 || $status >= 300) {
            // 401 invalid_client: client_secret differs; invalid_code: used or expired; 404: no such route.
            error_log("[solis-session] code exchange rejected: HTTP $status ($url)");
            return null;
        }
        $data  = json_decode($body, true);
        $token = is_array($data) ? ($data['access_token'] ?? null) : null;
        if (!is_string($token) || !preg_match('/\A[A-Za-z0-9._-]+\z/', $token)) {
            return null;
        }
        return [$token, (int) ($data['expires_in'] ?? $this->cookieMaxAge)];
    }

    /**
     * Where to go after signing in or out: `next` when it is under this
     * application, else its base. Never elsewhere: no open redirect.
     */
    private function nextUrl(): string
    {
        $base = $this->publicBase();
        $next = (string) Url::param($this->requestUrl(), 'next');
        $url  = '';
        if (!preg_match('/[\\\\\x00-\x20\x7f]/', $next)) {
            if (str_starts_with($next, '/') && !str_starts_with($next, '//')) {
                $url = preg_replace('#\A(https?://[^/]+).*\z#i', '$1', $base) . $next;
            } elseif (preg_match('#\Ahttps?://#i', $next)) {
                $url = $next;
            }
        }
        return $url === $base || str_starts_with($url, $base . '/') || str_starts_with($url, $base . '?') ? $url : $base . '/';
    }

    private function clearAppCookie(): string
    {
        return $this->buildCookie((string) $this->appCookie, '', 0, $this->appCookiePath());
    }

    private function appCookiePath(): string
    {
        return $this->cookiePath ?? $this->basePath() . '/';
    }

    private function buildCookie(string $name, string $value, int $maxAge, string $path): string
    {
        $secure = is_bool($this->cookieSecure) ? $this->cookieSecure : $this->isHttps();
        return implode('; ', array_filter([
            "$name=$value",
            "Path=$path",
            $this->cookieDomain === null ? '' : "Domain={$this->cookieDomain}",
            "Max-Age=$maxAge",
            $this->cookieHttpOnly ? 'HttpOnly' : '',
            $secure ? 'Secure' : '',
            "SameSite={$this->cookieSameSite}",
        ]));
    }

    private function isPageRequest(): bool
    {
        return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && !$this->isXhrOrJson()
            && str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html');
    }

    /**
     * Why nobody is signed in, for debug. Never the token or the cookies
     * themselves, only what a token claims about itself (not verified).
     */
    private function logUnauthenticated(?string $token): void
    {
        $what = 'no token (no ' . $this->cookieName . ' cookie, no Bearer header)';
        if ($token !== null) {
            try {
                $c = json_decode(Jwks::b64uDecode(explode('.', $token)[1] ?? ''), true);
            } catch (\Throwable) {
                $c = null;
            }
            $what = 'token from the ' . ($this->fromCookie ? 'cookie' : 'Bearer header') . ' refused, unverified '
                . (is_array($c) ? json_encode(['aud' => $c['aud'] ?? null, 'iss' => $c['iss'] ?? null,
                    'exp' => isset($c['exp']) ? gmdate('c', (int) $c['exp']) : null], JSON_UNESCAPED_SLASHES) : 'and not a JWT');
        }
        error_log('[solis-session] not authenticated: ' . ($_SERVER['REQUEST_METHOD'] ?? '?') . ' ' . $this->path()
            . ' service=' . ($this->serviceName ?? '-') . ': ' . $what);
    }

    /** @return array<string,mixed>|null the verified payload, or null */
    private function verify(string $token, ?string $audience): ?array
    {
        try {
            // With service_name set, the token must name this service in `aud`,
            // exactly as the Ruby middleware requires — otherwise a token issued
            // for any other application would be accepted here.
            $claims = Jwt::verify($token, $this->jwks, $this->leeway, null, $audience);
            if ($this->withdrawn?->withdrawn($claims)) {
                throw new Exception('This session has ended');
            }
            return $claims;
        } catch (Exception $e) {
            // Keys out of reach is an outage, not a bad token: always logged.
            if ($this->debug || $e instanceof JwksUnavailableException) {
                error_log('[solis-session] token rejected: ' . $e->getMessage());
            }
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
                    $this->fromCookie = false;
                    return $own;
                }
            } catch (Exception $e) {
                // A key identity refuses is no reason to ignore a valid session
                // sent along (a stray header): the session cookie is next.
                error_log('[solis-session] token exchange refused: ' . $e->getMessage());
            }
        }
        $cookie = $this->cookie($this->cookieName);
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
        $cookie = $this->bearerOnly ? '' : $this->cookie($this->cookieName);
        if ($cookie !== '') {
            return $cookie;
        }
        $auth = $this->authorization();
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

    private function authorization(): string
    {
        return (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    }

    private function cookie(string $name): string
    {
        // PHP spells `.` and space in a cookie's name `_`.
        $value = $_COOKIE[strtr($name, '. ', '__')] ?? '';
        return is_string($value) ? $value : '';
    }

    private function isHttps(): bool
    {
        return (($_SERVER['HTTPS'] ?? '') !== '' && ($_SERVER['HTTPS'] ?? 'off') !== 'off')
            || strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0])) === 'https';
    }

    private function origin(): string
    {
        return ($this->isHttps() ? 'https' : 'http') . '://' . (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    }

    /** The path the application lives under: public_url's, else the prefix a proxy stripped, else the script's folder. */
    private function basePath(): string
    {
        if ($this->publicUrl !== null) {
            return rtrim((string) parse_url($this->publicUrl, PHP_URL_PATH), '/');
        }
        $prefix = $this->forwardedPrefix();
        if ($prefix !== '') {
            return $prefix;
        }
        $script = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
        return str_starts_with($script, '/') && str_ends_with($script, '.php') ? rtrim(dirname($script), '/') : '';
    }

    private function forwardedPrefix(): string
    {
        $prefix = rtrim(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PREFIX'] ?? ''))[0]), '/');
        return preg_match('#\A(/[A-Za-z0-9._~%-]+)+\z#', $prefix) ? $prefix : '';
    }

    /** The application's base URL as the browser reaches it, without a trailing slash. */
    private function publicBase(): string
    {
        return $this->publicUrl ?? $this->origin() . $this->basePath();
    }

    /** The request's path within the application. */
    private function path(): string
    {
        $path = explode('?', (string) ($_SERVER['REQUEST_URI'] ?? '/'), 2)[0];
        $base = $this->basePath();
        if ($base !== '' && ($path === $base || str_starts_with($path, $base . '/'))) {
            $path = substr($path, strlen($base));
        }
        return $path === '' ? '/' : $path;
    }

    /** The request's URL as the browser sent it. */
    private function requestUrl(): string
    {
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        if ($this->publicUrl === null && $this->forwardedPrefix() === '') {
            return $this->origin() . $uri;
        }
        $query = explode('?', $uri, 2)[1] ?? '';
        return $this->publicBase() . $this->path() . ($query === '' ? '' : '?' . $query);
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
