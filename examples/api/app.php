<?php

declare(strict_types=1);

namespace Solis\Examples\Api;

use Solis\Session\Response;
use Solis\Session\Session;

/**
 * A JSON API in the platform's two lanes, with ONE Session configured with
 * both `anonymous` and `bearer_only`:
 *
 *   GET    /records       anyone; a token is optional, one that does not hold is a 401
 *   GET    /me            a Bearer token
 *   GET    /items         viewer, editor or admin on this service
 *   POST   /items         editor or admin   {"title": "…"}
 *   DELETE /items/{id}    admin
 *
 * Cookies are never read, and an API key is refused with identity's token
 * route to trade it at (Session::handle() answers that).
 *
 * @param string $itemsFile where the items live: PHP's built-in server keeps
 *                          nothing between requests
 * @param string $body      the request body (php://input)
 */
function handle(Session $session, string $itemsFile, string $body = ''): Response
{
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $path   = (string) (parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');

    if ($path === '/_health') {
        return Response::json(200, ['status' => 'ok']);
    }

    // 401 for a bad token or an API key; null means go on (signed in, or nobody).
    $refused = $session->handle();
    if ($refused !== null) {
        return $refused;
    }

    if ($method === 'GET' && $path === '/records') {
        $answer = ['records' => [
            ['id' => 'r1', 'title' => 'Charter of 1425'],
            ['id' => 'r2', 'title' => 'Map of Leuven, 1649'],
        ]];
        // Same answer for everyone; a signed-in caller is only named.
        if ($session->isAuthenticated()) {
            $answer['reader'] = $session->claims()?->email();
        }
        return Response::json(200, $answer);
    }

    if ($method === 'GET' && $path === '/me') {
        if (($denied = requireAppRole($session)) !== null) {
            return $denied;
        }
        $claims = $session->claims();
        return Response::json(200, [
            'sub'       => $claims?->subject(),
            'email'     => $claims?->email(),
            'tenant'    => $session->tenant() ?? $claims?->tenant(), // bound workspace, else the token's
            'roles'     => $claims?->roles() ?? [],
            'app_roles' => $session->appRoles(),
        ]);
    }

    $store = new Store($itemsFile);

    if ($method === 'GET' && $path === '/items') {
        return requireAppRole($session, 'viewer', 'editor', 'admin')
            ?? Response::json(200, ['items' => $store->all()]);
    }

    if ($method === 'POST' && $path === '/items') {
        if (($denied = requireAppRole($session, 'editor', 'admin')) !== null) {
            return $denied;
        }
        $in    = json_decode($body, true);
        $title = is_array($in) ? trim((string) ($in['title'] ?? '')) : '';
        if ($title === '') {
            return Response::json(422, ['error' => 'title is required']);
        }
        return Response::json(201, $store->add($title, (string) $session->claims()?->email()));
    }

    if ($method === 'DELETE' && preg_match('#\A/items/([^/]+)\z#', $path, $m)) {
        if (($denied = requireAppRole($session, 'admin')) !== null) {
            return $denied;
        }
        return $store->delete(rawurldecode($m[1]))
            ? new Response(204)
            : Response::json(404, ['error' => 'not found']);
    }

    return Response::json(404, ['error' => 'not found']);
}

/**
 * Session::requireAppRole() as a Response instead of a sent answer: 401 when
 * nobody is signed in, 403 without one of $roles (none given: any signed-in
 * caller). In a plain script `$session->requireAppRole([...])` sends the same
 * answer and exits.
 */
function requireAppRole(Session $session, string ...$roles): ?Response
{
    if (!$session->isAuthenticated()) {
        return Response::json(401, ['error' => 'Unauthorized']);
    }
    if ($roles !== [] && !$session->hasAppRole(...$roles)) {
        return Response::json(403, ['error' => 'Forbidden']);
    }
    return null;
}

/** Items in a JSON file, locked while read and written. */
final class Store
{
    public function __construct(private string $file)
    {
    }

    /** @return list<array{id:string,title:string,by:string}> */
    public function all(): array
    {
        return array_values($this->locked(static fn (array $data): array => [$data, $data['items']]));
    }

    /** @return array{id:string,title:string,by:string} */
    public function add(string $title, string $by): array
    {
        return $this->locked(static function (array $data) use ($title, $by): array {
            $item = ['id' => (string) ++$data['next'], 'title' => $title, 'by' => $by];
            $data['items'][$item['id']] = $item;
            return [$data, $item];
        });
    }

    public function delete(string $id): bool
    {
        return $this->locked(static function (array $data) use ($id): array {
            $found = isset($data['items'][$id]);
            unset($data['items'][$id]);
            return [$data, $found];
        });
    }

    /** Runs $change on the data under an exclusive lock; it returns [new data, result]. */
    private function locked(callable $change): mixed
    {
        $fh = fopen($this->file, 'c+');
        if ($fh === false) {
            throw new \RuntimeException('cannot open ' . $this->file);
        }
        try {
            flock($fh, LOCK_EX);
            $data = json_decode((string) stream_get_contents($fh), true);
            if (!is_array($data)) {
                $data = ['next' => 0, 'items' => []];
            }
            [$data, $result] = $change($data);
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) json_encode($data));
            return $result;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }
}
