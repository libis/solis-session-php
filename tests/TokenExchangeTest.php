<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\Exception;
use Solis\Session\Jwks;
use Solis\Session\Session;
use Solis\Session\TokenExchange;

/**
 * Tokens of its own: a session that does not name this service is traded at
 * identity for the service's own token. Mirrors test/session_exchange_test.rb
 * in the Ruby gem.
 */
final class TokenExchangeTest extends TestCase
{
    private const KID = 'exchange-test-key';
    private const SESSION = ['typ' => 'session', 'tenant' => 'libis', 'sid' => 's-1', 'aud' => ['todo'],
                             'roles' => ['user'], 'app_roles' => ['todo' => ['editor']]];

    private static \OpenSSLAsymmetricKey $key;
    private static string $jwksJson;

    /** @var array<int,array{url:string,headers:array<int,string>}> */
    private array $calls = [];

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
        $this->calls = [];
    }

    protected function tearDown(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_COOKIE[Session::COOKIE_NAME]);
    }

    private static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    /** @param array<string,mixed> $claims */
    private static function mint(array $claims): string
    {
        $input = self::b64u((string) json_encode(['kid' => self::KID, 'alg' => 'RS256']))
            . '.' . self::b64u((string) json_encode($claims + [
                'sub' => 'u-1', 'iat' => time(), 'exp' => time() + 600,
            ]));
        openssl_sign($input, $sig, self::$key, OPENSSL_ALGO_SHA256);
        return $input . '.' . self::b64u($sig);
    }

    private static function own(): string
    {
        return self::mint(['aud' => ['project-x'], 'tenant' => 'libis', 'tenant_member' => true,
                           'roles' => [], 'app_roles' => ['project-x' => ['reader']]]);
    }

    private function jwks(): Jwks
    {
        $json = self::$jwksJson;
        return new Jwks('https://identity.example.com/.well-known/jwks.json', 3600, null, fn () => $json);
    }

    /** Answers every trade with $status and $token. */
    private function exchange(int $status = 200, ?string $token = null): TokenExchange
    {
        return new TokenExchange(['transport' => function (string $url, array $headers) use ($status, $token) {
            $this->calls[] = compact('url', 'headers');
            return [$status, (string) json_encode(['access_token' => $token ?? self::own(), 'expires_in' => 300])];
        }]);
    }

    /** @param array<string,mixed> $options */
    private function session(TokenExchange $exchange, array $options = []): Session
    {
        return new Session('https://identity.example.com', $options + [
            'jwks' => $this->jwks(), 'service_name' => 'project-x', 'token_exchange' => true, 'exchange' => $exchange,
        ]);
    }

    // ── In Session ───────────────────────────────────────────────────────

    public function testASessionThatDoesNotNameTheServiceIsTradedForItsOwnToken(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = $cookie = self::mint(self::SESSION);
        $claims = $this->session($this->exchange())->authenticate();

        self::assertNotNull($claims);
        self::assertSame(['reader'], $claims->appRoles('project-x'));
        self::assertSame('https://identity.example.com/libis/project-x/auth/token', $this->calls[0]['url']);
        self::assertContains('Cookie: solis_session=' . $cookie, $this->calls[0]['headers']);
    }

    public function testTheConfiguredWorkspacePicksTheTokenUrl(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(self::SESSION);
        $this->session($this->exchange(), ['tenant' => 'kadoc'])->authenticate();
        self::assertSame('https://identity.example.com/kadoc/project-x/auth/token', $this->calls[0]['url']);
    }

    public function testARefusedExchangeIsUnauthenticated(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(self::SESSION);
        self::assertNull($this->session($this->exchange(403))->authenticate());
    }

    public function testOnlyASessionIsTraded(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(['typ' => 'app'] + self::SESSION);
        self::assertNull($this->session($this->exchange())->authenticate());
        self::assertSame([], $this->calls);
    }

    public function testABearerHeaderIsNeverTraded(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . self::mint(self::SESSION);
        self::assertNull($this->session($this->exchange())->authenticate());
        self::assertSame([], $this->calls);
    }

    public function testAnApiKeyHeaderIsTradedForItsOwnToken(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'ApiKey raw-key';
        $claims = $this->session($this->exchange())->authenticate();

        self::assertNotNull($claims);
        self::assertSame('https://identity.example.com/system/project-x/auth/token', $this->calls[0]['url']);
        self::assertContains('Authorization: ApiKey raw-key', $this->calls[0]['headers']);
    }

    // A stray header from a browser extension, found on the spike.
    public function testARefusedApiKeyFallsBackToTheSession(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'ApiKey stray';
        $_COOKIE[Session::COOKIE_NAME] = self::mint(self::SESSION);
        $own = self::own();
        $exchange = new TokenExchange(['transport' => function (string $url, array $headers) use ($own) {
            $this->calls[] = compact('url', 'headers');
            return in_array('Authorization: ApiKey stray', $headers, true)
                ? [401, '{"error":"unauthorized"}']
                : [200, (string) json_encode(['access_token' => $own])];
        }]);

        $claims = $this->session($exchange)->authenticate();
        self::assertNotNull($claims);
        self::assertSame(['reader'], $claims->appRoles('project-x'));
        self::assertCount(2, $this->calls);
    }

    public function testOffByDefault(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(self::SESSION);
        self::assertNull($this->session($this->exchange(), ['token_exchange' => false])->authenticate());
        self::assertSame([], $this->calls);
    }

    public function testASessionThatAlreadyNamesTheServiceIsUsedAsItIs(): void
    {
        $_COOKIE[Session::COOKIE_NAME] = self::mint(['aud' => ['project-x']] + self::SESSION);
        self::assertNotNull($this->session($this->exchange())->authenticate());
        self::assertSame([], $this->calls);
    }

    public function testTokenUrl(): void
    {
        $s = new Session('https://identity.example.com', ['jwks' => $this->jwks(), 'service_name' => 'todo', 'mountpoint' => '_']);
        self::assertSame('https://identity.example.com/_/libis/todo/auth/token', $s->tokenUrl('libis'));
        self::assertSame('https://identity.example.com/_/system/todo/auth/token', $s->tokenUrl());
        self::assertNull((new Session('https://identity.example.com', ['jwks' => $this->jwks()]))->tokenUrl('libis'));
    }

    // ── TokenExchange ────────────────────────────────────────────────────

    private static function tokenWithExp(int $exp): string
    {
        return 'x.' . self::b64u((string) json_encode(['exp' => $exp])) . '.y';
    }

    /** @param array<string,mixed> $extra */
    private function counting(int &$now, int $exp, array $extra = []): TokenExchange
    {
        return new TokenExchange($extra + [
            'clock'     => function () use (&$now): int { return $now; },
            'transport' => function (string $url, array $headers) use ($exp) {
                $this->calls[] = compact('url', 'headers');
                return [200, (string) json_encode(['access_token' => self::tokenWithExp($exp)])];
            },
        ]);
    }

    public function testOneExchangePerSessionAndUrl(): void
    {
        $now = 1000;
        $ex = $this->counting($now, 2000);
        $ex->forSession('cookie', ['sid' => 's-1', 'exp' => 5000], 'https://i/a/p/auth/token');
        $ex->forSession('cookie', ['sid' => 's-1', 'exp' => 5000], 'https://i/a/p/auth/token');
        self::assertCount(1, $this->calls);
        $ex->forSession('cookie', ['sid' => 's-1', 'exp' => 5000], 'https://i/b/p/auth/token');
        $ex->forSession('cookie2', ['sid' => 's-2', 'exp' => 5000], 'https://i/a/p/auth/token');
        self::assertCount(3, $this->calls);
    }

    public function testAskedAgainShortlyBeforeTheTokenExpires(): void
    {
        $now = 1000;
        $ex = $this->counting($now, 2000);
        $ex->forSession('c', ['sid' => 's', 'exp' => 9000], 'u');
        $now = 2000 - TokenExchange::REFRESH_SKEW - 1;
        $ex->forSession('c', ['sid' => 's', 'exp' => 9000], 'u');
        self::assertCount(1, $this->calls);
        $now = 2000 - TokenExchange::REFRESH_SKEW;
        $ex->forSession('c', ['sid' => 's', 'exp' => 9000], 'u');
        self::assertCount(2, $this->calls);
    }

    public function testNeverKeptPastTheSession(): void
    {
        $now = 1000;
        $ex = $this->counting($now, 9000);
        $ex->forSession('c', ['sid' => 's', 'exp' => 1500], 'u');
        $now = 1500 - TokenExchange::REFRESH_SKEW;
        $ex->forSession('c', ['sid' => 's', 'exp' => 1500], 'u');
        self::assertCount(2, $this->calls);
    }

    public function testBounded(): void
    {
        $now = 1000;
        $ex = $this->counting($now, 9000, ['max_entries' => 3]);
        for ($i = 0; $i < 5; $i++) {
            $now++;
            $ex->forSession('c', ['sid' => "s-$i"], 'u');
        }
        self::assertSame(3, $ex->size());
    }

    // PHP-FPM forgets everything between requests: cache_dir is what spans them.
    public function testTheFileCacheSpansInstancesAndHoldsNoPlainSecret(): void
    {
        $dir = sys_get_temp_dir() . '/solis-exchange-' . bin2hex(random_bytes(4));
        mkdir($dir);
        try {
            $now = 1000;
            $this->counting($now, 2000, ['cache_dir' => $dir])->forApiKey('raw-key', 'u');
            $this->counting($now, 2000, ['cache_dir' => $dir])->forApiKey('raw-key', 'u');
            self::assertCount(1, $this->calls);

            $files = glob($dir . '/solis_token_*.json') ?: [];
            self::assertCount(1, $files);
            self::assertStringNotContainsString('raw-key', basename($files[0]));
            self::assertSame(0600, fileperms($files[0]) & 0777);
        } finally {
            array_map('unlink', glob($dir . '/*') ?: []);
            rmdir($dir);
        }
    }

    public function testARefusalRaises(): void
    {
        $this->expectException(Exception::class);
        $this->expectExceptionCode(403);
        $this->exchange(403)->forSession('cookie', ['sid' => 's'], 'https://i/libis/p/auth/token');
    }

    public function testNoAccessTokenRaises(): void
    {
        $ex = new TokenExchange(['transport' => fn () => [200, '{}']]);
        $this->expectException(Exception::class);
        $this->expectExceptionMessage('no access_token');
        $ex->forSession('c', ['sid' => 's'], 'u');
    }
}
