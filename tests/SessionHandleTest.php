<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\Response;
use Solis\Session\Session;

/** Session::handle(): the lanes and sign-ins of the Ruby middleware. */
final class SessionHandleTest extends TestCase
{
    use Keys;

    private const PUBLIC = 'https://x.test/libis/egp';

    /** @var array<int,array{0:string,1:string,2:array<int,string>}> */
    private array $calls = [];

    /** @param array<string,mixed> $options */
    private function session(array $options = [], int $status = 200, array $answer = []): Session
    {
        return new Session('http://identity:9898', $options + [
            'service_name' => 'shop', 'tenant' => 'libis', 'jwks' => self::jwks('id'),
            'http' => function (string $method, string $url, array $headers) use ($status, $answer): array {
                $this->calls[] = [$method, $url, $headers];
                return [$status, (string) json_encode($answer), []];
            },
        ]);
    }

    private static function token(array $claims = []): string
    {
        return self::mint('id', $claims + ['aud' => ['shop'], 'tenant' => 'libis', 'app_roles' => ['shop' => ['viewer']]]);
    }

    /** @return array<string,mixed> */
    private static function body(?Response $r): array
    {
        return (array) json_decode((string) $r?->body, true);
    }

    // ── The plain flow ───────────────────────────────────────────────────

    public function testSignedInGoesOn(): void
    {
        $_COOKIE['solis_session'] = self::token();
        self::assertNull($this->session()->handle());
        self::assertSame('u-1', $this->session()->protect()?->subject());
    }

    public function testSignedOutGoesToTheWorkspacesLogin(): void
    {
        self::assertSame('http://identity:9898/libis/login?return_to=' . rawurlencode('https://app.test/page'),
            $this->session()->handle()?->header('Location'));
        self::assertSame('https://ident.test/in?return_to=' . rawurlencode('https://app.test/page'),
            $this->session(['login_url' => 'https://ident.test/in'])->handle()?->header('Location'));
    }

    public function testJsonClientsAndHalt401Get401(): void
    {
        self::assertSame(401, $this->session(['on_failure' => 'halt_401'])->handle()?->status);
        $this->request('/page', ['HTTP_ACCEPT' => 'application/json']);
        self::assertSame('{"error":"Unauthorized"}', $this->session()->handle()?->body);
    }

    public function testSkipPathsAreLeftAlone(): void
    {
        $this->request('/_health');
        self::assertNull($this->session(['skip_paths' => ['/_health']])->handle());
    }

    public function testAnOpenPathThatLeadsElsewhereIsNotOpen(): void
    {
        foreach (['/css/../admin', '/css/%2e%2e/admin', '/css/..%2fadmin', '/css/..%5cadmin', '/css/..'] as $path) {
            $this->request($path);
            self::assertSame(302, $this->session(['skip_paths' => ['/css/']])->handle()?->status, $path);
        }
        $this->request('/css/a..b/.x');
        self::assertNull($this->session(['skip_paths' => ['/css/']])->handle());
    }

    public function testACookieNameOfItsOwn(): void
    {
        $_COOKIE['shop_session'] = self::token();
        self::assertNull($this->session(['cookie_name' => 'shop_session'])->handle());
        self::assertSame(302, $this->session()->handle()?->status);
    }

    public function testACookieSentAsAnArrayIsNoCookie(): void
    {
        $_COOKIE['solis_session'] = ['x'];
        self::assertSame(302, $this->session()->handle()?->status);
    }

    public function testAForwardedPrefixIsPartOfTheReturnAddress(): void
    {
        $this->request('/page', ['HTTP_X_FORWARDED_PREFIX' => '/shop']);
        self::assertStringEndsWith(rawurlencode('https://app.test/shop/page'), (string) $this->session()->handle()?->header('Location'));
        $this->request('/page', ['HTTP_X_FORWARDED_PREFIX' => '@evil.test/x']);
        self::assertStringEndsWith(rawurlencode('https://app.test/page'), (string) $this->session()->handle()?->header('Location'));
    }

    public function testDebugSaysWhyWithoutTheToken(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'log');
        $old  = ini_set('error_log', $file);
        $_COOKIE['solis_session'] = $token = self::token(['aud' => ['other']]);
        $this->session(['debug' => true])->handle();
        ini_set('error_log', (string) $old);
        $log = (string) file_get_contents($file);
        self::assertStringContainsString("audience does not include 'shop'", $log);
        self::assertStringContainsString('["other"]', $log);
        self::assertStringNotContainsString($token, $log);
    }

    // ── Guests ───────────────────────────────────────────────────────────

    public function testAGuestRoleLetsPeopleIn(): void
    {
        $session = $this->session(['default_app_role' => 'guest']);
        self::assertNull($session->handle());
        self::assertTrue($session->isGuest());
        self::assertTrue($session->hasAppRole('guest', 'admin'));
        self::assertFalse($session->isAuthenticated());
    }

    public function testTheGuestRoleIdentityAdvertises(): void
    {
        $doc = static fn (): string => (string) json_encode(['app_guest_roles' => ['shop' => 'visitor']]);
        self::assertSame(['visitor'], $this->session(['default_app_role' => true, 'fetcher' => $doc])->appRoles());
        self::assertSame([], $this->session(['fetcher' => $doc])->appRoles(), 'only when asked for');
    }

    public function testARolelessPersonIsAnswered(): void
    {
        $_COOKIE['solis_session'] = self::mint('id', ['typ' => 'session', 'tenant' => 'libis', 'tenant_member' => true, 'aud' => ['other']]);
        self::assertSame(403, $this->session(['access_state' => true])->handle()?->status);
        self::assertNull($this->session(['access_state' => true, 'access_page' => false])->handle());
        self::assertNull($this->session(['access_state' => true, 'default_app_role' => 'guest'])->handle());
    }

    public function testRequireAppRole(): void
    {
        $_COOKIE['solis_session'] = self::token();
        self::assertTrue($this->session()->requireAppRole(['viewer'], false));
        ob_start();
        self::assertFalse($this->session()->requireAppRole(['admin'], false));
        self::assertSame('{"error":"Forbidden"}', ob_get_clean());
        self::assertSame(403, http_response_code());
    }

    public function testRequireRoleAnswersForbiddenAsJson(): void
    {
        $_COOKIE['solis_session'] = self::token(['roles' => ['user']]);
        self::assertTrue($this->session()->requireRole(['user'], false));
        ob_start();
        self::assertFalse($this->session()->requireRole(['tenant_admin'], false));
        self::assertSame('{"error":"Forbidden"}', ob_get_clean());
        self::assertSame(403, http_response_code());
    }

    public function testRoleChecksAnswer401WhenNobodyIsSignedIn(): void
    {
        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        foreach (['requireRole', 'requireAppRole'] as $check) {
            http_response_code(200);
            ob_start();
            self::assertFalse($this->session()->{$check}(['viewer'], false));
            self::assertSame('{"error":"Unauthorized"}', ob_get_clean(), $check);
            self::assertSame(401, http_response_code(), $check);
        }
        unset($_SERVER['HTTP_ACCEPT']);
    }

    public function testRequireRoleHasNoSuperAdminBypass(): void
    {
        $_COOKIE['solis_session'] = self::token(['roles' => ['super_admin']]);
        self::assertTrue($this->session()->requireRole(['super_admin'], false));
        ob_start();
        self::assertFalse($this->session()->requireRole(['tenant_admin'], false));
        self::assertSame('{"error":"Forbidden"}', ob_get_clean());
        self::assertSame(403, http_response_code());
    }

    // ── The open lane ────────────────────────────────────────────────────

    public function testNoTokenIsNobody(): void
    {
        $session = $this->session(['anonymous' => true, 'default_app_role' => 'guest']);
        self::assertNull($session->handle());
        self::assertTrue($session->isAnonymous());
        self::assertFalse($session->isGuest());
        self::assertSame([], $session->appRoles());
        $user = $session->policy()->buildInput($session->claims(), 'read')['user'];
        self::assertSame(['anyone'], $user['principals']);
        self::assertFalse($user['authenticated']);
    }

    public function testABearerThatDoesNotHoldIsA401(): void
    {
        $this->request('/page', ['HTTP_AUTHORIZATION' => 'Bearer stale']);
        $r = $this->session(['anonymous' => true])->handle();
        self::assertSame(401, $r?->status);
        self::assertSame('Bearer error="invalid_token"', $r->header('WWW-Authenticate'));
        self::assertArrayNotHasKey('token_url', self::body($r));
    }

    public function testACookieThatDoesNotHoldIsNobody(): void
    {
        $_COOKIE['solis_session'] = 'stale';
        self::assertNull($this->session(['anonymous' => true])->handle());
    }

    public function testSignedInWithoutAccessIsNobodyNotA403(): void
    {
        $_COOKIE['solis_session'] = self::mint('id', ['typ' => 'session', 'tenant' => 'libis', 'tenant_member' => true, 'aud' => ['other']]);
        $session = $this->session(['anonymous' => true, 'access_state' => true]);
        self::assertNull($session->handle());
        self::assertSame('no_role', $session->access()['reason'] ?? null);
    }

    // ── Bearer only ──────────────────────────────────────────────────────

    private const BEARER = ['anonymous' => true, 'bearer_only' => true, 'token_exchange' => true, 'access_state' => true,
        'app_cookie' => 'solis_shop', 'public_url' => self::PUBLIC];

    public function testABearerIsTheProtectedLane(): void
    {
        $this->request('/page', ['HTTP_AUTHORIZATION' => 'Bearer ' . self::token()]);
        $session = $this->session(self::BEARER);
        self::assertNull($session->handle());
        self::assertTrue($session->isAuthenticated());
    }

    public function testCookiesAreNeverRead(): void
    {
        foreach (['solis_session', 'solis_shop'] as $name) {
            $_COOKIE = [$name => self::token()];
            $session = $this->session(self::BEARER);
            self::assertNull($session->handle());
            self::assertTrue($session->isAnonymous(), $name);
        }
    }

    public function testAnApiKeyIsRefusedWithTheWayToTradeIt(): void
    {
        $this->request('/page', ['HTTP_AUTHORIZATION' => 'ApiKey k1']);
        $r = $this->session(self::BEARER + ['identity_public_url' => 'https://ident.test/'])->handle();
        self::assertSame(401, $r?->status);
        self::assertSame('Bearer error="invalid_request"', $r->header('WWW-Authenticate'));
        self::assertSame('https://ident.test/libis/shop/auth/token', self::body($r)['token_url']);
        self::assertSame([], $this->calls);
    }

    public function testATokenThatDoesNotHoldNamesTheTokenRoute(): void
    {
        $this->request('/page', ['HTTP_AUTHORIZATION' => 'Bearer -']);
        self::assertSame('http://identity:9898/libis/shop/auth/token', self::body($this->session(self::BEARER)->handle())['token_url']);
    }

    public function testNoSignInAtTheEndpoint(): void
    {
        $this->request('/libis/egp/_login');
        self::assertNull($this->session(self::BEARER)->handle());
    }

    // ── The one-time code ────────────────────────────────────────────────

    private const HANDOFF = ['code_handoff' => true, 'client_secret' => 'top'];

    public function testTheCodeIsTradedForACookieOfThisHost(): void
    {
        $this->request('/page?a=1&_code=abc&_counter=2');
        $r = $this->session(self::HANDOFF, 200, ['access_token' => 'h.p.s', 'expires_in' => 600])->handle();
        self::assertSame('https://app.test/page?a=1', $r?->header('Location'));
        self::assertSame(['solis_session=h.p.s; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax'], $r->cookies());
        [$method, $url, $headers] = $this->calls[0];
        self::assertSame(['POST', 'http://identity:9898/libis/shop/auth/exchange'], [$method, $url]);
        self::assertContains('Authorization: Code abc', $headers);
        self::assertContains('X-Client-Secret: top', $headers);
    }

    public function testTheExchangeSitsBesideTheLogin(): void
    {
        $this->request('/page?_code=abc');
        $this->session(['code_handoff' => true, 'login_url' => 'https://ident.test/a/b/login'])->handle();
        self::assertSame('https://ident.test/a/b/auth/exchange', $this->calls[0][1]);
    }

    public function testARefusedCodeGoesBackToTheLoginWithTheCounterOnly(): void
    {
        $this->request('/page?_code=abc&_counter=2');
        $r = $this->session(self::HANDOFF, 401)->handle();
        self::assertStringEndsWith(rawurlencode('https://app.test/page?_counter=2'), (string) $r?->header('Location'));
        self::assertSame([], $r?->cookies());
    }

    public function testTheLoopEnds(): void
    {
        $this->request('/page?_code=abc&_counter=5');
        self::assertSame(508, $this->session(self::HANDOFF, 401)->handle()?->status);
    }

    public function testATokenThatCouldWriteAnotherCookieIsRefused(): void
    {
        $this->request('/page?_code=abc');
        $r = $this->session(self::HANDOFF, 200, ['access_token' => "x; Domain=evil\r\n"])->handle();
        self::assertSame([], $r?->cookies());
    }

    public function testWithoutTheHandoffACodeIsNothing(): void
    {
        $this->request('/page?_code=abc');
        self::assertSame(302, $this->session()->handle()?->status);
        self::assertSame([], $this->calls);
    }

    // ── Signing in at the application itself ─────────────────────────────

    private const APP = ['app_cookie' => 'solis_shop', 'public_url' => self::PUBLIC,
        'identity_public_url' => 'https://ident.test', 'default_app_role' => 'guest'];

    public function testTheSignInPathGoesToIdentityAndBack(): void
    {
        foreach (['/_login', '/libis/egp/_login'] as $path) {
            $this->request($path . '?next=%2Flibis%2Fegp%2Fx');
            self::assertSame('https://ident.test/libis/shop/login?return_to=' . rawurlencode(self::PUBLIC . '/_login?next=%2Flibis%2Fegp%2Fx'),
                $this->session(self::APP)->handle()?->header('Location'));
        }
    }

    public function testTheTokenGoesIntoACookieOfItsOwn(): void
    {
        $this->request('/_login?next=%2Flibis%2Fegp%2Fx&_code=abc&_counter=1');
        $r = $this->session(self::APP, 200, ['access_token' => 'h.p.s'])->handle();
        self::assertSame('http://identity:9898/libis/shop/auth/exchange', $this->calls[0][1], 'inside');
        self::assertSame(self::PUBLIC . '/_login?next=%2Flibis%2Fegp%2Fx', $r?->header('Location'));
        self::assertSame(['solis_shop=h.p.s; Path=/libis/egp/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax'], $r->cookies());
    }

    /** @return array<string,array{0:string,1:string}> */
    public static function nexts(): array
    {
        return [
            'a path here'     => ['/libis/egp/x?y=1', self::PUBLIC . '/x?y=1'],
            'a URL here'      => [self::PUBLIC . '/x', self::PUBLIC . '/x'],
            'nothing'         => ['', self::PUBLIC . '/'],
            'another app'     => ['/libis/other', self::PUBLIC . '/'],
            'a longer name'   => ['/libis/egpx', self::PUBLIC . '/'],
            'another host'    => ['https://evil.test/libis/egp/', self::PUBLIC . '/'],
            'no scheme'       => ['//evil.test/libis/egp/', self::PUBLIC . '/'],
            'backslash'       => ['/\\evil.test', self::PUBLIC . '/'],
            'userinfo'        => ['https://x.test@evil.test/libis/egp/', self::PUBLIC . '/'],
            'a line break'    => ["/libis/egp/\r\nX: y", self::PUBLIC . '/'],
        ];
    }

    /** @dataProvider nexts */
    public function testNextStaysUnderTheApplication(string $next, string $expected): void
    {
        $_COOKIE['solis_shop'] = self::token();
        $this->request('/_login?next=' . rawurlencode($next));
        self::assertSame($expected, $this->session(self::APP)->handle()?->header('Location'));
    }

    public function testTheAppCookieSignsIn(): void
    {
        $_COOKIE['solis_shop'] = self::token();
        $session = $this->session(self::APP);
        self::assertNull($session->handle());
        self::assertTrue($session->isAuthenticated());
        self::assertSame(self::PUBLIC . '/_login', $session->signInUrl());
        self::assertSame(self::PUBLIC . '/_logout', $session->signOutUrl());
    }

    public function testSigningOutForgetsOnlyThisCookie(): void
    {
        $_COOKIE['solis_shop'] = self::token();
        $this->request('/_logout');
        $r = $this->session(self::APP)->handle();
        self::assertSame(self::PUBLIC . '/', $r?->header('Location'));
        self::assertSame(['solis_shop=; Path=/libis/egp/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'], $r->cookies());
    }

    public function testAnExpiredAppCookieIsRenewedOnAPageLoadOnly(): void
    {
        $_COOKIE['solis_shop'] = 'stale';
        $r = $this->session(self::APP)->handle();
        self::assertStringStartsWith('https://ident.test/libis/shop/login?', (string) $r?->header('Location'));
        self::assertStringStartsWith('solis_shop=; ', $r?->cookies()[0] ?? '');
        $this->request('/page', ['HTTP_ACCEPT' => 'application/json']);
        self::assertNull($this->session(self::APP)->handle(), 'a guest');
    }

    public function testItNeedsAServiceAndAWorkspace(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->session(['tenant' => null] + self::APP);
    }

    // ── Logout, navbar, policy ───────────────────────────────────────────

    public function testLogoutClearsTheCookieWhereItWasSet(): void
    {
        $session = $this->session(['cookie_domain' => '.x.test']);
        ob_start();
        $session->logout(false);
        ob_end_clean();
        self::assertSame(302, http_response_code());
        self::assertSame('http://identity:9898/logout', $session->logoutUrl());
    }

    public function testTheNavbarIsFetchedWithThePersonsSession(): void
    {
        $_COOKIE['solis_session'] = $token = self::token();
        self::assertSame('[]', $this->session()->navbar('https://app.test/'));
        [, $url, $headers] = $this->calls[0];
        self::assertStringStartsWith('http://identity:9898/libis/navbar?home_url=https%3A%2F%2Fapp.test%2F&return_to=', $url);
        self::assertContains('Cookie: solis_session=' . $token, $headers);
        self::assertSame('', $this->session([], 503)->navbar());
    }

    public function testPolicyFailsClosed(): void
    {
        $session = $this->session(['opa_url' => 'http://127.0.0.1:9']);
        ob_start();
        self::assertFalse($session->authorize('read', [], [], false)->allow());
        self::assertSame('Forbidden', json_decode((string) ob_get_clean(), true)['error']);
        self::assertSame(403, http_response_code());
    }
}
