<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\LobbyGate;
use Solis\Session\Response;
use Solis\Session\Session;

/** Through solis-lobby once per session, and never locked out by it. */
final class LobbyGateTest extends TestCase
{
    use Keys;

    private const LOBBY  = 'https://ident.test/_lobby';
    private const ISSUER = 'https://ident.test';

    /** @var string[] */
    private array $log = [];
    private int $probes = 0;

    /** @param array<string,mixed> $lobby */
    private function session(array $lobby = [], bool|\Throwable $up = true): Session
    {
        return new Session('https://ident.test', [
            'service_name' => 'shop', 'jwks' => self::jwks('id'),
            'lobby' => $lobby + [
                'url' => self::LOBBY, 'issuer' => self::ISSUER, 'jwks' => self::jwks('lobby'),
                'health_check' => function () use ($up): bool {
                    $this->probes++;
                    return $up instanceof \Throwable ? throw $up : $up;
                },
                'logger' => function (string $m): void { $this->log[] = $m; },
            ],
        ]);
    }

    /** @param array<string,mixed> $claims */
    private function signIn(array $claims = []): void
    {
        $_COOKIE['solis_session'] = self::mint('id', $claims + ['aud' => ['shop'], 'sid' => 's-1']);
    }

    /** @param array<string,mixed> $claims */
    private function pass(array $claims = [], string $kid = 'lobby'): void
    {
        $_COOKIE['solis_lobby_pass'] = self::mint($kid, $claims + ['iss' => self::ISSUER, 'sid' => 's-1', 'apps' => ['shop']]);
    }

    private static function assertToLobby(?Response $r, string $back = 'https://app.test/page?_lobby_counter=1'): void
    {
        self::assertNotNull($r);
        self::assertSame(302, $r->status);
        self::assertSame(self::LOBBY . '/shop/enter?return_to=' . urlencode($back), $r->header('Location'));
        self::assertSame('no-store', $r->header('Cache-Control'));
        self::assertSame('no-store', $r->header('Cache-Control'));
    }

    public function testWithoutAPassThePersonGoesThroughTheLobby(): void
    {
        $this->signIn();
        self::assertToLobby($this->session()->handle());
    }

    public function testRequireLobbySendsIt(): void
    {
        $this->signIn();
        $session = $this->session();
        ob_start();
        $session->requireLobby(false);
        self::assertSame('Redirecting…', ob_get_clean());
        self::assertSame(302, http_response_code());
    }

    public function testAPassLetsThePersonIn(): void
    {
        $this->signIn();
        $this->pass();
        self::assertNull($this->session()->handle());
        self::assertSame(0, $this->probes);
    }

    public function testBackFromTheLobbyTheCounterLeavesTheAddress(): void
    {
        $this->request('/page?a.b=1&_lobby_counter=1&c=%20x');
        $this->signIn();
        $this->pass();
        self::assertSame('https://app.test/page?a.b=1&c=%20x', $this->session()->handle()?->header('Location'));
    }

    public function testTheReturnAddressKeepsTheQuery(): void
    {
        $this->request('/page?q=a+b&_lobby_counter=2');
        $this->signIn();
        self::assertToLobby($this->session()->handle(), 'https://app.test/page?q=a+b&_lobby_counter=3');
    }

    /** @return array<string,array{0:array<string,mixed>,1?:string}> */
    public static function wrongPasses(): array
    {
        return [
            'another session'    => [['sid' => 's-2']],
            'another person'     => [['sub' => 'u-2']],
            'another service'    => [['apps' => ['dam']]],
            'another issuer'     => [['iss' => 'https://evil.test']],
            'expired'            => [['exp' => time() - 3600]],
            'without an expiry'  => [['exp' => null]],
            'signed by another'  => [[], 'id'],
        ];
    }

    /**
     * @dataProvider wrongPasses
     * @param array<string,mixed> $claims
     */
    public function testAWrongPassIsNoPass(array $claims, string $kid = 'lobby'): void
    {
        $this->signIn();
        $this->pass($claims, $kid);
        self::assertToLobby($this->session()->handle());
    }

    public function testAMalformedPassIsNoPass(): void
    {
        $this->signIn();
        $_COOKIE['solis_lobby_pass'] = 'x.y.z';
        self::assertToLobby($this->session()->handle());
        $_COOKIE['solis_lobby_pass'] = ['array'];
        self::assertToLobby($this->session()->handle());
    }

    /** @return array<string,array{0:array<string,string>}> */
    public static function notNavigations(): array
    {
        return [
            'a post'            => [['REQUEST_METHOD' => 'POST']],
            'an XHR'            => [['HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest']],
            'fetch()'           => [['HTTP_SEC_FETCH_MODE' => 'cors', 'HTTP_SEC_FETCH_DEST' => 'empty']],
            'an iframe'         => [['HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'iframe']],
            'a JSON client'     => [['HTTP_ACCEPT' => 'application/json']],
        ];
    }

    /**
     * @dataProvider notNavigations
     * @param array<string,string> $headers
     */
    public function testOnlyAPageLoadIsInterrupted(array $headers): void
    {
        $this->request('/page', $headers);
        $this->signIn();
        self::assertNull($this->session()->handle());
    }

    public function testABearerIsNeverSentToTheLobby(): void
    {
        $this->request('/page', ['HTTP_AUTHORIZATION' => 'Bearer ' . self::mint('id', ['aud' => ['shop'], 'sid' => 's-1'])]);
        self::assertNull($this->session()->handle());
    }

    public function testASignedOutPersonGoesToTheLoginNotTheLobby(): void
    {
        $r = $this->session()->handle();
        self::assertStringStartsWith('https://ident.test/system/login?', (string) $r?->header('Location'));
    }

    // ── Fails open ───────────────────────────────────────────────────────

    public function testASessionWithoutSidIsLetThrough(): void
    {
        $this->signIn(['sid' => '']);
        self::assertNull($this->session()->handle());
        self::assertStringContainsString('no sid', $this->log[0]);
    }

    public function testALobbyThatIsDownLetsEveryoneIn(): void
    {
        $this->signIn();
        self::assertNull($this->session([], false)->handle());
        self::assertNull($this->session([], new \RuntimeException('timeout'))->handle());
    }

    public function testDownIsAskedOncePerInterval(): void
    {
        $this->signIn();
        $session = $this->session([], false);
        $session->handle();
        $session->handle();
        self::assertSame(1, $this->probes);
        self::assertCount(1, $this->log, 'and said once');
    }

    public function testKeysOutOfReachLetThePersonIn(): void
    {
        $this->signIn();
        $this->pass();
        self::assertNull($this->session(['jwks' => self::brokenJwks()])->handle());
        self::assertStringContainsString('unverifiable', $this->log[0]);
    }

    public function testARefetchForAnUnknownKeyThatFailsLetsThePersonIn(): void
    {
        $answers = 0;
        $good    = self::jwksJson('other');
        $jwks    = new \Solis\Session\Jwks('https://keys.test/x', 3600, null, function () use (&$answers, $good): string {
            return $answers++ === 0 ? $good : throw new \Solis\Session\Exception('down');
        });
        $this->signIn();
        $this->pass();
        self::assertNull($this->session(['jwks' => $jwks])->handle());
    }

    private static function jwksJson(string $kid): string
    {
        $rsa = openssl_pkey_get_details(self::key($kid))['rsa'];
        return (string) json_encode(['keys' => [['kty' => 'RSA', 'kid' => $kid, 'n' => self::b64u($rsa['n']), 'e' => self::b64u($rsa['e'])]]]);
    }

    public function testALoopEnds(): void
    {
        $this->request('/page?_lobby_counter=5');
        $this->signIn();
        self::assertNull($this->session()->handle());
        self::assertStringContainsString('5 redirects', $this->log[0]);
    }

    public function testItCanBeSwitchedOff(): void
    {
        $this->signIn();
        self::assertNull($this->session(['enabled' => false])->handle());
        putenv('SOLIS_LOBBY_ENABLED=false');
        self::assertNull($this->session()->handle());
    }

    public function testAnIncompleteGateIsNoGate(): void
    {
        $log = [];
        $logger = function (string $m) use (&$log): void { $log[] = $m; };
        self::assertNull(LobbyGate::build(['url' => self::LOBBY, 'logger' => $logger], 'shop'));
        self::assertNull(LobbyGate::build(['url' => self::LOBBY, 'issuer' => self::ISSUER, 'logger' => $logger], null));
        self::assertStringContainsString('missing issuer', $log[0]);
        self::assertStringContainsString('missing service_name', $log[1]);
        self::assertNull(LobbyGate::build(null, 'shop'));
    }

    public function testHealthIsKeptAcrossRequestsInTheCacheDir(): void
    {
        $dir = sys_get_temp_dir() . '/lobby_' . bin2hex(random_bytes(4));
        mkdir($dir);
        $check = function (): bool { $this->probes++; return true; };
        $this->signIn();
        foreach ([1, 2] as $_) {
            $session = new Session('https://ident.test', ['service_name' => 'shop', 'jwks' => self::jwks('id'), 'cache_dir' => $dir,
                'lobby' => ['url' => self::LOBBY, 'issuer' => self::ISSUER, 'jwks' => self::jwks('lobby'), 'health_check' => $check]]);
            self::assertToLobby($session->handle());
        }
        self::assertSame(1, $this->probes);
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }
}
