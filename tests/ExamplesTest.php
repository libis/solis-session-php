<?php

declare(strict_types=1);

namespace Solis\Session\Tests;

use PHPUnit\Framework\TestCase;
use Solis\Session\Response;
use Solis\Session\Session;
use Solis\Session\TokenExchange;

require_once __DIR__ . '/../examples/api/app.php';
require_once __DIR__ . '/../examples/whoami/app.php';
require_once __DIR__ . '/../examples/policy/app.php';
require_once __DIR__ . '/../examples/handoff_test/app.php';

/** examples/api, examples/whoami and examples/policy, with tokens signed here. */
final class ExamplesTest extends TestCase
{
    use Keys;

    private string $items = '';

    private function token(array $appRoles, array $more = []): string
    {
        return self::mint('id', $more + ['email' => 'jane@example.org', 'aud' => ['todo'], 'tenant' => 'libis',
            'roles' => ['user'], 'app_roles' => ['todo' => $appRoles]]);
    }

    private function api(string $method, string $path, string $auth = '', string $body = '', array $cookies = []): Response
    {
        $this->request($path, ['REQUEST_METHOD' => $method, 'HTTP_ACCEPT' => 'application/json']
            + ($auth !== '' ? ['HTTP_AUTHORIZATION' => $auth] : []));
        $_COOKIE = $cookies;
        $this->items = $this->items ?: (string) tempnam(sys_get_temp_dir(), 'items');
        $session = new Session('http://identity.test', [
            'service_name' => 'todo', 'anonymous' => true, 'bearer_only' => true, 'jwks' => self::jwks('id'),
        ]);
        return \Solis\Examples\Api\handle($session, $this->items, $body);
    }

    protected function tearDown(): void
    {
        if ($this->items !== '') {
            @unlink($this->items);
        }
        $_SERVER = $this->savedServer;
        $_COOKIE = [];
    }

    public function testApiLanes(): void
    {
        // The open lane.
        self::assertSame(200, $this->api('GET', '/records')->status);
        $named = $this->api('GET', '/records', 'Bearer ' . $this->token(['viewer']));
        self::assertSame('jane@example.org', json_decode($named->body, true)['reader']);
        $bad = $this->api('GET', '/records', 'Bearer not-a-token');
        self::assertSame(401, $bad->status);
        self::assertStringContainsString('invalid_token', (string) $bad->header('WWW-Authenticate'));

        // The bearer-only lane.
        self::assertSame(401, $this->api('GET', '/items')->status);
        $key = $this->api('GET', '/items', 'ApiKey abc');
        self::assertSame(401, $key->status);
        self::assertSame('http://identity.test/system/todo/auth/token', json_decode($key->body, true)['token_url']);
        self::assertSame(401, $this->api('GET', '/items', '', '', ['solis_session' => $this->token(['admin'])])->status,
            'a cookie is never read');

        self::assertSame(200, $this->api('GET', '/items', 'Bearer ' . $this->token(['viewer']))->status);
        self::assertSame(403, $this->api('POST', '/items', 'Bearer ' . $this->token(['viewer']), '{"title":"x"}')->status);
        self::assertSame(422, $this->api('POST', '/items', 'Bearer ' . $this->token(['editor']), '{}')->status);
        $made = $this->api('POST', '/items', 'Bearer ' . $this->token(['editor']), '{"title":"Scan the charter"}');
        self::assertSame(201, $made->status);
        self::assertSame(['id' => '1', 'title' => 'Scan the charter', 'by' => 'jane@example.org'], json_decode($made->body, true));
        self::assertSame('Scan the charter', json_decode($this->api('GET', '/items', 'Bearer ' . $this->token(['viewer']))->body, true)['items'][0]['title']);
        self::assertSame(403, $this->api('DELETE', '/items/1', 'Bearer ' . $this->token(['editor']))->status);
        self::assertSame(204, $this->api('DELETE', '/items/1', 'Bearer ' . $this->token(['admin']))->status);
        self::assertSame(404, $this->api('DELETE', '/items/1', 'Bearer ' . $this->token(['admin']))->status);
        self::assertSame(403, $this->api('GET', '/items', 'Bearer ' . $this->token([]))->status, 'no role here');

        $other = self::mint('id', ['aud' => ['cms'], 'app_roles' => ['todo' => ['admin']]]);
        self::assertSame(401, $this->api('GET', '/items', 'Bearer ' . $other)->status, 'a token for another service');

        $me = $this->api('GET', '/me', 'Bearer ' . $this->token(['viewer']));
        self::assertSame(200, $me->status);
        self::assertSame(['viewer'], json_decode($me->body, true)['app_roles']);
        self::assertSame('libis', json_decode($me->body, true)['tenant']);
        self::assertSame(200, $this->api('GET', '/_health')->status);
    }

    private function whoami(string $path, array $cookies = []): Response
    {
        $this->request($path, ['HTTPS' => '', 'HTTP_HOST' => 'whoami.test']);
        $_COOKIE = $cookies;
        $session = new Session('http://identity.test', ['tenant' => 'libis', 'jwks' => self::jwks('id'),
            'http' => static fn (): array => [200, '<nav id="identity-navbar">navbar</nav>', []]]);
        return \Solis\Examples\WhoAmI\handle($session, 'http://identity.test');
    }

    public function testWhoAmI(): void
    {
        $out = $this->whoami('/');
        self::assertSame(302, $out->status);
        self::assertStringStartsWith('http://identity.test/libis/login?return_to=http%3A%2F%2Fwhoami.test%2F', (string) $out->header('Location'));

        $session = self::mint('id', [
            'email' => 'jane@example.org', 'preferred_username' => 'jane', 'typ' => 'session',
            'tenant' => 'libis', 'tenant_name' => 'LIBIS', 'roles' => ['user', 'tenant_admin'],
            'app_roles' => ['todo' => ['editor']], 'auth_provider' => 'keycloak',
            'branding' => ['app_name' => 'LIBIS', 'primary_color' => '#0b5394',
                'secondary_color' => 'red;}</style><script>', 'logo_url' => '/images/logo.svg'],
        ]);
        $appToken = self::mint('id', ['application' => 'todo', 'fee_paid' => true]);
        $page = $this->whoami('/', ['solis_session' => $session, 'todo_session' => $appToken, 'plain' => 'not a jwt']);
        self::assertSame(200, $page->status);
        foreach ([
            'jane@example.org', 'LIBIS (<code>libis</code>)', '>tenant_admin<', '<code>todo</code>', 'keycloak',
            '<code>' . substr($session, 0, 20) . '…</code>', '<code>id</code>', 'background: #0b5394',
            'background: transparent', 'src="http://identity.test/images/logo.svg"',
            '<code>todo_session</code> — application token', '&quot;fee_paid&quot;: true',
            '<nav id="identity-navbar">navbar</nav>',
            'href="http://identity.test/logout?return_to=http%3A%2F%2Fwhoami.test%2F"',
        ] as $want) {
            self::assertStringContainsString($want, $page->body);
        }
        self::assertStringNotContainsString('</style><script>', $page->body);
        self::assertStringNotContainsString('<code>plain</code>', $page->body);

        $json = $this->whoami('/whoami.json', ['solis_session' => $session]);
        self::assertSame('jane', json_decode($json->body, true)['preferred_username']);
    }

    private function records(string $method, string $path, string $opa, string $auth = '', string $body = ''): Response
    {
        $this->request($path, ['REQUEST_METHOD' => $method, 'HTTP_ACCEPT' => 'application/json']
            + ($auth !== '' ? ['HTTP_AUTHORIZATION' => $auth] : []));
        $this->items = $this->items ?: (string) tempnam(sys_get_temp_dir(), 'records');
        $session = new Session('http://identity.test', ['service_name' => 'records', 'anonymous' => true,
            'bearer_only' => true, 'opa_url' => $opa, 'jwks' => self::jwks('id')]);
        return \Solis\Examples\Policy\handle($session, $this->items, $body);
    }

    private function person(string $sub, string $tenant, string ...$roles): string
    {
        return 'Bearer ' . self::mint('id', ['sub' => $sub, 'aud' => ['records'], 'tenant' => $tenant,
            'tenant_member' => true, 'app_roles' => ['records' => $roles]]);
    }

    /**
     * The real policy in a real OPA:
     *   docker compose -f examples/policy/compose.yaml up -d opa
     *   docker compose run --rm -e SOLIS_TEST_OPA_URL=http://host.docker.internal:8181 test
     */
    public function testPolicy(): void
    {
        $opa = (string) getenv('SOLIS_TEST_OPA_URL');
        if ($opa === '') {
            self::markTestSkipped('SOLIS_TEST_OPA_URL not set: start OPA with examples/policy/compose.yaml');
        }
        [$jane, $admin, $kadoc] = [$this->person('u-jane', 'libis', 'editor'), $this->person('u-admin', 'libis', 'admin'),
            $this->person('u-k', 'kadoc', 'editor')];
        $titles = fn (string $auth): array => array_column(json_decode($this->records('GET', '/records', $opa, $auth)->body, true)['records'], 'title');

        self::assertSame(['Charter of 1425'], $titles(''), 'anyone sees the public record');
        self::assertSame(['Charter of 1425', 'Inventory draft'], $titles($jane), 'a member also sees the workspace\'s');
        self::assertSame(['Charter of 1425', 'Letters from Leuven'], $titles($kadoc), 'another workspace sees its own');

        $no = $this->records('GET', '/records/2', $opa);
        self::assertSame(403, $no->status);
        self::assertSame('denied by application', json_decode($no->body, true)['reason']);

        $edit = $this->records('PUT', '/records/2', $opa, $jane, '{"title":"x"}');
        self::assertSame(403, $edit->status);
        self::assertSame('no rule allows edit on record', json_decode($edit->body, true)['reason']);
        self::assertSame(200, $this->records('PUT', '/records/2', $opa, $admin, '{"title":"Inventory 2026"}')->status);

        self::assertSame(403, $this->records('POST', '/records', $opa, '', '{"title":"x"}')->status, 'nobody cannot create');
        $made = $this->records('POST', '/records', $opa, $jane, '{"title":"Jane\'s notes"}');
        self::assertSame(201, $made->status);
        $id = json_decode($made->body, true)['id'];
        self::assertSame(403, $this->records('GET', "/records/$id", $opa, $kadoc)->status, 'other workspaces do not read it');
        self::assertSame(403, $this->records('DELETE', "/records/$id", $opa, $kadoc)->status, 'nor delete it');
        self::assertSame(204, $this->records('DELETE', "/records/$id", $opa, $jane)->status, 'the creator deletes it');
        self::assertSame(403, $this->records('GET', '/records/3', $opa, $admin)->status, 'an admin does not read another workspace');
        self::assertSame(422, $this->records('POST', '/records', $opa, $jane, '{}')->status);
    }

    public function testPolicyFailsClosed(): void
    {
        $out = $this->records('GET', '/records/1', 'http://127.0.0.1:9');
        self::assertSame(403, $out->status);
        self::assertSame(['unavailable'], json_decode($out->body, true)['layers']);
    }

    /** The app against an identity that takes the code "good" with the secret "s3cret", and the API key "key1". */
    private function handoff(string $path, array $headers = [], array $cookies = []): Response
    {
        $this->request($path, $headers + ['HTTPS' => '']);
        $_COOKIE = $cookies;
        $answer = static fn (string $sub): array => [200, (string) json_encode(['expires_in' => 600,
            'access_token' => self::mint('id', ['sub' => $sub, 'aud' => ['myapp'], 'tenant' => 'libis', 'exp' => 4102444800,
                'app_roles' => ['myapp' => ['editor']]])]), []];
        $session = \Solis\Examples\HandoffTest\session('http://identity.test/_', 'libis', 'myapp', 's3cret', [
            'jwks' => self::jwks('id'),
            'http' => static fn (string $method, string $url, array $sent): array =>
                $method === 'POST' && $url === 'http://identity.test/_/libis/myapp/auth/exchange'
                    && in_array('Authorization: Code good', $sent, true) && in_array('X-Client-Secret: s3cret', $sent, true)
                    ? $answer('jane') : [401, '{"error":"invalid_code"}', []],
            'exchange' => new TokenExchange(['transport' => static fn (string $url, array $sent): array =>
                $url === 'http://identity.test/_/libis/myapp/auth/token' && in_array('Authorization: ApiKey key1', $sent, true)
                    ? $answer('machine') : [401, '{}']]),
        ]);
        $out = \Solis\Examples\HandoffTest\handle($session);
        self::assertNotNull($out);
        return $out;
    }

    public function testHandoffBrowser(): void
    {
        $out = $this->handoff('/');
        self::assertSame(302, $out->status);
        self::assertSame('http://identity.test/_/libis/myapp/login?return_to=http%3A%2F%2Fapp.test%2F', $out->header('Location'));

        $out = $this->handoff('/?a=1&_code=good&_counter=1');
        self::assertSame(302, $out->status);
        self::assertSame('http://app.test/?a=1', $out->header('Location'), 'the clean URL');
        self::assertSame(1, preg_match('/\Amyapp_session=([^;]+);/', (string) $out->header('Set-Cookie'), $m));

        $home = json_decode($this->handoff('/', [], ['myapp_session' => $m[1]])->body, true);
        self::assertSame(['jane', 'libis', '2100-01-01T00:00:00Z'], [$home['sub'], $home['tenant'], $home['exp']]);
        self::assertSame(404, $this->handoff('/nothing', [], ['myapp_session' => $m[1]])->status);

        $out = $this->handoff('/?_code=used&_counter=1');
        self::assertSame(302, $out->status, 'a refused code goes back to sign in');
        self::assertNull($out->header('Set-Cookie'));
        self::assertSame(508, $this->handoff('/?_code=used&_counter=5')->status, 'but not for ever');
    }

    public function testHandoffBearer(): void
    {
        self::assertSame(200, $this->handoff('/health')->status);
        self::assertSame(401, $this->handoff('/me', ['HTTP_ACCEPT' => 'application/json'])->status);
        self::assertSame(400, $this->handoff('/token')->status, 'no key');
        self::assertSame(502, $this->handoff('/token', ['HTTP_X_API_KEY' => 'nope'])->status, 'a refused key');

        $token = json_decode($this->handoff('/token', ['HTTP_X_API_KEY' => 'key1'])->body, true)['access_token'];
        $me    = $this->handoff('/me', ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]);
        self::assertSame('machine', json_decode($me->body, true)['sub']);
    }
}
