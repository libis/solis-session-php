<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\Exception;
use Solis\Session\InvitationsClient;
use Solis\Session\InvitationsException;

// Mirrors test/invitations_client_test.rb in the Ruby gem.
final class InvitationsClientTest extends TestCase
{
    /** @var array<int,array<string,mixed>> */
    private array $calls = [];

    private function client(int $status = 201, string $body = '{"id":"inv-1","status":"pending"}', array $opts = []): InvitationsClient
    {
        return new InvitationsClient('https://identity.example.com', 'raw-key', $opts + [
            'transport' => function (string $method, string $url, array $headers, ?string $reqBody) use ($status, $body) {
                $this->calls[] = compact('method', 'url', 'headers', 'reqBody');
                return [$status, $body];
            },
        ]);
    }

    public function testRequiresIdentityBaseAndApiKey(): void
    {
        $this->expectException(Exception::class);
        new InvitationsClient('https://x', ' ');
    }

    public function testInvitePostsTheAddressRolesAndAppRoles(): void
    {
        $r = $this->client(opts: ['mountpoint' => '_'])
            ->invite('kadoc', 'jane@example.com', ['app_roles' => ['todo' => ['editor']], 'context' => ['project' => 'p1']]);
        self::assertSame(['id' => 'inv-1', 'status' => 'pending'], $r);
        self::assertSame('POST', $this->calls[0]['method']);
        self::assertSame('https://identity.example.com/_/api/tenants/kadoc/invitations', $this->calls[0]['url']);
        self::assertContains('Authorization: ApiKey raw-key', $this->calls[0]['headers']);
        self::assertSame(['address' => 'jane@example.com', 'roles' => ['user'], 'app_roles' => ['todo' => ['editor']],
                          'context' => ['project' => 'p1']], json_decode($this->calls[0]['reqBody'], true));
    }

    public function testAppRolesAreAnObjectEvenWhenEmptyAndContextIsLeftOut(): void
    {
        $this->client()->invite('kadoc', 'jane@example.com');
        self::assertStringContainsString('"app_roles":{}', $this->calls[0]['reqBody']);
        self::assertArrayNotHasKey('context', json_decode($this->calls[0]['reqBody'], true));
    }

    public function testARefusalCarriesTheStatusAndIdentitysReason(): void
    {
        try {
            $this->client(422, '{"error":"role_not_held","message":"You can only give roles you hold yourself."}')
                 ->invite('kadoc', 'jane@example.com', ['app_roles' => ['todo' => ['admin']]]);
            self::fail('expected a refusal');
        } catch (InvitationsException $e) {
            self::assertSame(422, $e->getCode());
            self::assertSame('role_not_held', $e->reason());
            self::assertStringContainsString('You can only give roles you hold yourself.', $e->getMessage());
        }
    }

    public function testANonJsonRefusalStillThrows(): void
    {
        try {
            $this->client(503, 'down')->list('kadoc');
            self::fail('expected a refusal');
        } catch (InvitationsException $e) {
            self::assertSame(503, $e->getCode());
            self::assertNull($e->reason());
        }
    }

    public function testListAndRevoke(): void
    {
        self::assertSame(2, $this->client(200, '{"invitations":[],"seats_used":2}')->list('kadoc')['seats_used']);
        self::assertSame(['GET', 'https://identity.example.com/api/tenants/kadoc/invitations'],
            [$this->calls[0]['method'], $this->calls[0]['url']]);
        self::assertTrue($this->client(200, '{"revoked":true}')->revoke('kadoc', 'inv 1'));
        self::assertSame(['DELETE', 'https://identity.example.com/api/tenants/kadoc/invitations/inv%201'],
            [$this->calls[1]['method'], $this->calls[1]['url']]);
    }

    public function testTheWorkspaceIsEscapedAndRequired(): void
    {
        $this->client(200, '{}')->list('a/b');
        self::assertSame('https://identity.example.com/api/tenants/a%2Fb/invitations', $this->calls[0]['url']);
        $this->expectException(Exception::class);
        $this->client(200, '{}')->list('');
    }
}
