<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\ForwardedBaseUrl;

// Mirrors test/forwarded_base_url_test.rb in the Ruby gem.
final class ForwardedBaseUrlTest extends TestCase
{
    /**
     * @param array<string,string> $headers
     * @return array<string,string>
     */
    private static function server(array $headers, string $remote = '10.0.1.5'): array
    {
        return $headers + ['REMOTE_ADDR' => $remote, 'HTTP_HOST' => 'car:4567'];
    }

    public function testAPathPrefixBehindTraefik(): void
    {
        $s = self::server(['HTTP_X_FORWARDED_PREFIX' => '/libis/car', 'HTTP_X_FORWARDED_HOST' => 'solis.libis.be',
                           'HTTP_X_FORWARDED_PROTO' => 'https']);
        $f = new ForwardedBaseUrl();
        self::assertSame('https://solis.libis.be/libis/car', $f->baseUrl($s));
        self::assertSame('/libis/car', $f->prefix($s));
    }

    public function testCustomDomainWithoutPrefix(): void
    {
        $s = self::server(['HTTP_X_FORWARDED_HOST' => 'data.customer.org', 'HTTP_X_FORWARDED_PROTO' => 'https']);
        self::assertSame('https://data.customer.org', (new ForwardedBaseUrl())->baseUrl($s));
    }

    public function testFirstValueOfAListWins(): void
    {
        $s = self::server(['HTTP_X_FORWARDED_HOST' => 'a.example.org, b.example.org', 'HTTP_X_FORWARDED_PROTO' => 'https, http']);
        self::assertSame('https://a.example.org', (new ForwardedBaseUrl())->baseUrl($s));
    }

    public function testUntrustedAddressIsIgnored(): void
    {
        $s = self::server(['HTTP_X_FORWARDED_HOST' => 'evil.example', 'HTTP_X_FORWARDED_PREFIX' => '/x'], '203.0.113.9');
        $f = new ForwardedBaseUrl('https://solis.libis.be/libis/car/');
        self::assertSame('https://solis.libis.be/libis/car', $f->baseUrl($s));
        self::assertSame('', $f->prefix($s));
    }

    public function testIpv6AndMappedPeers(): void
    {
        $f = new ForwardedBaseUrl();
        $h = ['HTTP_X_FORWARDED_HOST' => 'a.example.org'];
        self::assertSame('http://a.example.org', $f->baseUrl(self::server($h, '::ffff:10.0.0.7')));
        self::assertNull($f->baseUrl(self::server($h, '::ffff:203.0.113.9')));
        self::assertSame('http://a.example.org', $f->baseUrl(self::server($h, '::1')));
        self::assertSame('http://a.example.org', $f->baseUrl(self::server($h, 'fd12:3456::1')));
        self::assertNull($f->baseUrl(self::server($h, 'not-an-ip')));
    }

    public function testTrustedProxiesCanBeConfigured(): void
    {
        $f = new ForwardedBaseUrl(null, ['203.0.113.0/24']);
        self::assertSame('http://a.example.org', $f->baseUrl(self::server(['HTTP_X_FORWARDED_HOST' => 'a.example.org'], '203.0.113.9')));
        self::assertNull($f->baseUrl(self::server(['HTTP_X_FORWARDED_HOST' => 'a.example.org'])));
    }

    public function testNoHeadersAndNoFallbackLeavesLinkBuildersInCharge(): void
    {
        self::assertNull((new ForwardedBaseUrl())->baseUrl(self::server([])));
    }

    public function testBadValuesAreNotUsed(): void
    {
        $s = self::server(['HTTP_X_FORWARDED_HOST' => 'evil.example/x?', 'HTTP_X_FORWARDED_PREFIX' => '/a b',
                           'HTTP_X_FORWARDED_PROTO' => 'javascript']);
        self::assertSame('http://car:4567', (new ForwardedBaseUrl())->baseUrl($s));
    }

    public function testJoin(): void
    {
        self::assertSame('https://host/libis/car/ex/cars', ForwardedBaseUrl::join('https://host/libis/car/', '/ex/cars'));
    }
}
