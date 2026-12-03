<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\AccessState;
use Solis\Session\Jwks;
use Solis\Session\Session;

/**
 * Signed in, but no access here ('access_state' => true). Mirrors
 * test/access_state_test.rb in the Ruby gem.
 */
final class AccessStateTest extends TestCase
{
    private const KID = 'access-test-key';
    private const SESSION = ['typ' => 'session', 'email' => 'jane@example.org', 'tenant' => 'kadoc',
                             'tenants' => ['kadoc', 'libis'], 'tenant_member' => true, 'aud' => ['workbench']];

    private static \OpenSSLAsymmetricKey $key;
    private static string $jwksJson;

    public static function setUpBeforeClass(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($key);
        self::$key = $key;
        $rsa = openssl_pkey_get_details($key)['rsa'];
        self::$jwksJson = (string) json_encode(['keys' => [[
            'kty' => 'RSA', 'use' => 'sig', 'kid' => self::KID, 'alg' => 'RS256',
            'n'   => self::b64u($rsa['n']), 'e' => self::b64u($rsa['e']),
        ]]]);
    }

    protected function setUp(): void
    {
        $_SERVER['HTTP_HOST']   = 'localhost';
        $_SERVER['REQUEST_URI'] = '/notes';
    }

    protected function tearDown(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['HTTP_ACCEPT'], $_COOKIE[Session::COOKIE_NAME]);
    }

    private static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    /** @param array<string,mixed> $claims */
    private static function mint(array $claims): string
    {
        $input = self::b64u((string) json_encode(['kid' => self::KID, 'alg' => 'RS256']))
            . '.' . self::b64u((string) json_encode($claims + ['sub' => 'u-1', 'iat' => time(), 'exp' => time() + 600]));
        openssl_sign($input, $sig, self::$key, OPENSSL_ALGO_SHA256);
        return $input . '.' . self::b64u($sig);
    }

    /** @param array<string,mixed> $options */
    private function session(array $options = []): Session
    {
        $json = self::$jwksJson;
        return new Session('https://identity.example.com', $options + [
            'jwks' => new Jwks('https://identity.example.com/.well-known/jwks.json', 3600, null, fn () => $json),
            'service_name' => 'todo', 'access_state' => true,
        ]);
    }

    /** @param array<string,mixed> $claims */
    private function withSession(array $claims = []): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint($claims + self::SESSION);
    }

    public function testAMemberWithoutARole(): void
    {
        $this->withSession();
        $s = $this->session();
        self::assertNull($s->authenticate(), 'still no session for this service');
        $access = $s->access();
        self::assertSame('no_role', $access['reason']);
        self::assertSame('kadoc', $access['tenant']);
        self::assertSame('todo', $access['application']);
        self::assertSame('jane@example.org', $access['email']);
        self::assertTrue($s->hasNoAccess());
    }

    public function testANonMember(): void
    {
        $this->withSession(['tenant_member' => false]);
        self::assertSame('not_a_member', $this->session()->access()['reason']);
    }

    public function testAMemberWhoseSessionLooksThroughAnotherWorkspace(): void
    {
        $this->withSession();
        self::assertSame('other_workspace', $this->session(['tenant' => 'libis'])->access()['reason']);
        self::assertSame('not_a_member', $this->session(['tenant' => 'abv'])->access()['reason']);
    }

    public function testRequireLoginAnswers403JsonNotARedirect(): void
    {
        $this->withSession();
        $_SERVER['HTTP_ACCEPT'] = 'application/json';
        ob_start();
        $this->session()->requireLogin(null, false);
        $body = (string) ob_get_clean();
        self::assertSame(403, http_response_code());
        self::assertSame('no_access', json_decode($body, true)['error']);
        self::assertSame('no_role', json_decode($body, true)['reason']);
    }

    public function testRequireRoleShowsThePageToABrowser(): void
    {
        $this->withSession();
        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        ob_start();
        self::assertFalse($this->session(['access_request_url' => 'https://intranet.example/access?ws={tenant}&back={return_to}'])
            ->requireRole(['tenant_admin'], false));
        $html = (string) ob_get_clean();
        self::assertSame(403, http_response_code());
        self::assertStringContainsString('No access to todo', $html);
        self::assertStringContainsString('href="https://identity.example.com/"', $html);
        self::assertStringContainsString('href="https://identity.example.com/logout"', $html);
        self::assertStringContainsString('https://intranet.example/access?ws=kadoc&amp;back=http%3A%2F%2Flocalhost%2Fnotes', $html);
    }

    public function testNoTokenHasNoState(): void
    {
        self::assertNull($this->session()->access());
    }

    public function testOnlyAPersonsSessionGetsAState(): void
    {
        $this->withSession(['typ' => 'app']);
        self::assertNull($this->session()->access());
    }

    public function testOffByDefault(): void
    {
        $this->withSession();
        self::assertNull($this->session(['access_state' => false])->access());
        self::assertNull($this->session(['service_name' => null])->access(), 'needs a service name');
    }

    public function testAnAuthenticatedTokenWithoutARoleCarriesTheState(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(['aud' => ['todo'], 'tenant' => 'kadoc', 'tenant_member' => false, 'app_roles' => []]);
        $s = $this->session();
        self::assertNotNull($s->authenticate());
        self::assertSame('not_a_member', $s->access()['reason']);
    }

    public function testAnAuthenticatedTokenWithARoleHasNoState(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(['aud' => ['todo'], 'tenant' => 'kadoc', 'tenant_member' => true,
                                                     'app_roles' => ['todo' => ['editor']]]);
        self::assertNull($this->session()->access());
    }

    // ── AccessState itself ───────────────────────────────────────────────

    public function testCallingApplicationsAndSuperAdminsHaveNoState(): void
    {
        self::assertNull(AccessState::forToken(['sub' => 'app:k7m2', 'tenant_member' => false], 'todo'));
        self::assertNull(AccessState::forToken(['sub' => 'u', 'roles' => ['super_admin']], 'todo'));
    }

    public function testThePageEscapesWhatItShows(): void
    {
        $html = AccessState::html(AccessState::build('no_role', ['email' => '<b>x</b>'], '<app>', 't'), '/', '/logout');
        self::assertStringNotContainsString('<b>x</b>', $html);
        self::assertStringNotContainsString('<app>', $html);
    }

    public function testTheJsonHasTheGemsKeys(): void
    {
        $state = AccessState::build('other_workspace', [], 'todo', 'libis');
        self::assertSame(['error' => 'no_access', 'reason' => 'other_workspace',
                          'message' => AccessState::MESSAGES['other_workspace'], 'tenant' => 'libis',
                          'application' => 'todo', 'request_access_url' => null],
            json_decode(AccessState::json($state), true));
    }
}
