<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\BearerClient;
use Solis\Session\Exception;
use Solis\Session\TokenCommand;
use Solis\Session\TokenExchange;

final class BearerClientTest extends TestCase
{
    use Keys;

    private const ROUTE = 'https://ident.test/libis/shop/auth/token';

    /** @var array<int,array{0:string,1:string,2:array<int,string>,3:?string}> */
    private array $sent = [];
    private int $trades = 0;

    /** @param array<int,array{0:int,1:string}> $answers */
    private function options(array $answers = [[200, 'ok']], int $identity = 200): array
    {
        return [
            'http' => function (string $method, string $url, array $headers, ?string $body) use (&$answers): array {
                $this->sent[] = [$method, $url, $headers, $body];
                return [...(array_shift($answers) ?? [200, 'ok']), []];
            },
            'exchange' => new TokenExchange(['transport' => function () use ($identity): array {
                $this->trades++;
                return [$identity, (string) json_encode(['access_token' => 't' . $this->trades, 'expires_in' => 300])];
            }]),
        ];
    }

    public function testItSendsTheBearerAndKeepsIt(): void
    {
        $client = new BearerClient('k', ['token_url' => self::ROUTE] + $this->options());
        self::assertSame('ok', $client->get('https://data.test/x')['body']);
        $client->post('https://data.test/x', ['json' => ['a' => 1]]);
        self::assertSame(1, $this->trades);
        self::assertContains('Authorization: Bearer t1', $this->sent[0][2]);
        self::assertSame('{"a":1}', $this->sent[1][3]);
        self::assertContains('Content-Type: application/json', $this->sent[1][2]);
    }

    public function testA401IsRetriedOnceWithANewToken(): void
    {
        $client = new BearerClient('k', ['token_url' => self::ROUTE] + $this->options([[401, ''], [401, 'still']]));
        self::assertSame(401, $client->get('https://data.test/x')['status']);
        self::assertSame(2, $this->trades);
        self::assertCount(2, $this->sent);
        self::assertContains('Authorization: Bearer t2', $this->sent[1][2]);
    }

    public function testForgettingReachesTheCacheDirToo(): void
    {
        $dir = sys_get_temp_dir() . '/forget_' . bin2hex(random_bytes(4));
        mkdir($dir);
        $n = 0;
        $make = static function () use ($dir, &$n): TokenExchange {
            return new TokenExchange(['cache_dir' => $dir, 'transport' => static function () use (&$n): array {
                return [200, (string) json_encode(['access_token' => 't' . ++$n])];
            }]);
        };
        $make()->forApiKey('k', self::ROUTE);
        self::assertSame('t1', $make()->forApiKey('k', self::ROUTE));
        $make()->forget('k', self::ROUTE);
        self::assertSame('t2', $make()->forApiKey('k', self::ROUTE));
        array_map('unlink', glob($dir . '/*') ?: []);
        rmdir($dir);
    }

    public function testTheRouteFromItsParts(): void
    {
        $client = new BearerClient('k', ['identity_url' => 'https://ident.test/', 'tenant' => 'libis', 'application' => 'shop']);
        self::assertSame(self::ROUTE, $client->tokenUrl());
        $this->expectExceptionMessage('missing tenant, application');
        new BearerClient('k', ['identity_url' => 'https://ident.test']);
    }

    public function testDiscoverAsksTheEndpointWithoutTheKey(): void
    {
        $options = $this->options([[401, (string) json_encode(['token_url' => self::ROUTE])]]);
        $client  = BearerClient::discover('https://data.test/x', 'secret-key', $options);
        self::assertSame(self::ROUTE, $client->tokenUrl());
        self::assertStringNotContainsString('secret-key', (string) json_encode($this->sent));
    }

    public function testDiscoverSaysWhenTheEndpointDoesNot(): void
    {
        $this->expectException(Exception::class);
        $this->expectExceptionMessage('does not name its token route (HTTP 200)');
        BearerClient::discover('https://data.test/x', 'k', $this->options());
    }

    // ── solis-token ──────────────────────────────────────────────────────

    /** @return array{0:int,1:string,2:string} */
    private function command(array $argv, array $options): array
    {
        $out = fopen('php://memory', 'w+');
        $err = fopen('php://memory', 'w+');
        $code = TokenCommand::run($argv, $out, $err, $options);
        return [$code, (string) stream_get_contents($out, -1, 0), (string) stream_get_contents($err, -1, 0)];
    }

    public function testTheCommandPrintsABearer(): void
    {
        putenv('SOLIS_API_KEY=k');
        self::assertSame([0, "t1\n", ''], $this->command(['--token-url', self::ROUTE], $this->options()));
        self::assertSame([0, "Authorization: Bearer t2\n", ''], $this->command(['--token-url=' . self::ROUTE, '--header'], $this->options()));
    }

    public function testTheCommandReadsAKeyFile(): void
    {
        $file = (string) tempnam(sys_get_temp_dir(), 'key');
        file_put_contents($file, "k\n");
        self::assertSame(0, $this->command(['--token-url', self::ROUTE, '--key-file', $file], $this->options())[0]);
        unlink($file);
    }

    public function testTheCommandRefusesAKeyOnTheCommandLineWithoutEchoingIt(): void
    {
        putenv('SOLIS_API_KEY=k');
        [$code, , $err] = $this->command(['--token-url', self::ROUTE, '--api-key=secret'], $this->options());
        self::assertSame(2, $code);
        self::assertStringNotContainsString('secret', $err);
        self::assertSame(2, $this->command([], $this->options())[0]);
        putenv('SOLIS_API_KEY');
        self::assertSame(2, $this->command(['--token-url', self::ROUTE], $this->options())[0]);
    }

    public function testTheCommandSaysWhenIdentityRefuses(): void
    {
        putenv('SOLIS_API_KEY=k');
        [$code, $out] = $this->command(['--token-url', self::ROUTE], $this->options([], 403));
        self::assertSame([1, ''], [$code, $out]);
    }

    public function testTheExecutableRuns(): void
    {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/../bin/solis-token') . ' --help', $out, $code);
        self::assertSame(0, $code);
        self::assertStringStartsWith('Usage: solis-token', $out[0]);
    }
}
