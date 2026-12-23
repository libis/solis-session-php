<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\Jwks;
use Solis\Session\Session;
use Solis\Session\SmallCache;
use Solis\Session\WithdrawnSessions;

/** TOK-09: a session identity ended before its token expires is refused. */
final class WithdrawnSessionsTest extends TestCase
{
    use Keys;

    private const JWKS_URL = 'https://id.test/.well-known/jwks.json';

    private static function h(string $value): string
    {
        return hash('sha256', $value);
    }

    /** @param array<string,mixed> $list */
    private static function beside(array $list, ?SmallCache $cache = null): WithdrawnSessions
    {
        $list = WithdrawnSessions::beside(self::JWKS_URL, $cache ?? new SmallCache(), static function (string $url) use ($list): string {
            self::assertSame('https://id.test/.well-known/withdrawn-sessions.json', $url);
            return (string) json_encode($list);
        });
        self::assertNotNull($list);
        return $list;
    }

    public function testAListedSession(): void
    {
        $w = self::beside(['sessions' => [self::h('gone') => 9], 'accounts' => []]);
        self::assertTrue($w->withdrawn(['sid' => 'gone', 'sub' => 'a', 'iat' => 5]));
        self::assertFalse($w->withdrawn(['sid' => 'here', 'sub' => 'a', 'iat' => 5]));
        self::assertFalse($w->withdrawn(['sub' => 'a', 'iat' => 5]));
    }

    public function testAnAccountEntry(): void
    {
        $w = self::beside(['accounts' => [
            self::h('all')  => [['before' => 100, 'until' => 900]],
            self::h('some') => [['before' => 100, 'until' => 900, 'sessions_only' => true, 'keep' => self::h('mine')]],
        ]]);
        self::assertTrue($w->withdrawn(['sub' => 'all', 'iat' => 99]));
        self::assertFalse($w->withdrawn(['sub' => 'all', 'iat' => 100]));
        self::assertFalse($w->withdrawn(['sub' => 'some', 'iat' => 99]));
        self::assertFalse($w->withdrawn(['sub' => 'some', 'sid' => 'mine', 'iat' => 99]));
        self::assertTrue($w->withdrawn(['sub' => 'some', 'sid' => 'other', 'iat' => 99]));
    }

    public function testAnOutageKeepsTheLastListAndIsNotRetriedAtOnce(): void
    {
        $cache = new SmallCache();
        $url   = 'https://id.test/.well-known/withdrawn-sessions.json';
        $cache->set('withdrawn:' . $url, ['at' => time() - 31, 'list' => ['sessions' => [self::h('gone') => 9], 'accounts' => []]], 60);
        $reads = 0;
        $w = WithdrawnSessions::beside(self::JWKS_URL, $cache, static function () use (&$reads): string {
            $reads++;
            throw new \RuntimeException('down');
        });
        $log = ini_set('error_log', '/dev/null');
        self::assertTrue($w->withdrawn(['sid' => 'gone']));
        self::assertFalse($w->withdrawn(['sid' => 'here']));
        ini_set('error_log', (string) $log);
        self::assertSame(1, $reads);
    }

    public function testNoListAndNonsense(): void
    {
        self::assertFalse(self::beside([1])->withdrawn(['sid' => 'gone', 'sub' => 'a']));
        self::assertFalse(self::beside(['sessions' => 'x', 'accounts' => 3])->withdrawn(['sid' => 'gone', 'sub' => 'a']));
        self::assertNull(WithdrawnSessions::beside('https://id.test/keys', new SmallCache()));
    }

    public function testTheSessionRefusesTheToken(): void
    {
        foreach (['here' => true, 'gone' => false] as $sid => $signedIn) {
            $_COOKIE[Session::COOKIE_NAME] = self::mint('k', ['sid' => $sid, 'aud' => ['dam'], 'tenant' => 'acme']);
            $session = new Session('https://id.test', [
                'service_name' => 'dam',
                'jwks' => self::jwks('k'), 'withdrawn' => self::beside(['sessions' => [self::h('gone') => 9]]),
            ]);
            self::assertSame($signedIn, $session->isAuthenticated(), $sid);
        }
    }
}
