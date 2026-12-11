<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use Solis\Session\Exception;
use Solis\Session\Jwks;

/** A signing key, tokens signed with it, and a clean request to send them in. */
trait Keys
{
    /** @var array<string,\OpenSSLAsymmetricKey> */
    private static array $keys = [];

    private array $savedServer = [];

    protected function setUp(): void
    {
        $this->savedServer = $_SERVER;
        $_COOKIE = [];
        $this->request('/page');
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->savedServer;
        $_COOKIE = [];
        putenv('SOLIS_LOBBY_ENABLED');
        putenv('SOLIS_API_KEY');
    }

    /** @param array<string,string> $headers as in $_SERVER */
    private function request(string $uri, array $headers = []): void
    {
        $_SERVER = $headers + [
            'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri, 'HTTP_HOST' => 'app.test', 'HTTPS' => 'on',
            'HTTP_ACCEPT' => 'text/html,*/*', 'SCRIPT_NAME' => '/index.php',
        ];
    }

    private static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    private static function key(string $kid): \OpenSSLAsymmetricKey
    {
        return self::$keys[$kid] ??= openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    /** @param array<string,mixed> $claims */
    private static function mint(string $kid, array $claims): string
    {
        $input = self::b64u((string) json_encode(['kid' => $kid, 'alg' => 'RS256'])) . '.'
            . self::b64u((string) json_encode($claims + ['sub' => 'u-1', 'iat' => time(), 'exp' => time() + 600]));
        openssl_sign($input, $sig, self::key($kid), OPENSSL_ALGO_SHA256);
        return $input . '.' . self::b64u($sig);
    }

    private static function jwks(string ...$kids): Jwks
    {
        $keys = [];
        foreach ($kids as $kid) {
            $rsa    = openssl_pkey_get_details(self::key($kid))['rsa'];
            $keys[] = ['kty' => 'RSA', 'use' => 'sig', 'kid' => $kid, 'alg' => 'RS256',
                'n' => self::b64u($rsa['n']), 'e' => self::b64u($rsa['e'])];
        }
        return new Jwks('https://keys.test/jwks.json', 3600, null, static fn (): string => (string) json_encode(['keys' => $keys]));
    }

    private static function brokenJwks(): Jwks
    {
        return new Jwks('https://keys.test/jwks.json', 3600, null, static fn () => throw new Exception('connection refused'));
    }
}
