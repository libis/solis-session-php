<?php

declare(strict_types=1);

namespace Solis\Examples\HandoffTest;

use Solis\Session\Exception;
use Solis\Session\Response;
use Solis\Session\Session;

/**
 * Minimal test app for solis-identity's code handoff (Authorization: Code +
 * X-Client-Secret) and for Bearer access.
 *
 *   /        browser: who signed in; reaching it means the handoff worked
 *   /me      every verified claim, with the cookie or Authorization: Bearer
 *   /token   swaps X-Api-Key for a Bearer token
 *   /logout  drops this app's cookie and goes to identity's logout
 *   /health  liveness, no sign-in
 *
 * @return Response|null null when the answer is already sent (logout)
 */
function handle(Session $session): ?Response
{
    $path = (string) (parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');
    if ($path === '/health') {
        return json(['ok' => true]);
    }
    // Machine flow, open too: the API key is the credential.
    if ($path === '/token') {
        return token($session, (string) ($_SERVER['HTTP_X_API_KEY'] ?? ''));
    }

    // Exchanges ?_code=, or sends a browser to sign in (a JSON client: 401).
    $answer = $session->handle();
    if ($answer !== null) {
        return $answer;
    }
    $claims = $session->claims()?->all() ?? [];

    switch ($path) {
        case '/':
            return json([
                'sub'       => $claims['sub'] ?? null,
                'email'     => $claims['email'] ?? null,
                'tenant'    => $session->tenant(),
                'app_roles' => $claims['app_roles'] ?? (object) [],
                'exp'       => gmdate('Y-m-d\TH:i:s\Z', (int) ($claims['exp'] ?? 0)),
            ]);
        case '/me':
            return json($claims);
        case '/logout':
            $session->logout(false);
            return null;
        default:
            return json(['error' => 'not found'], 404);
    }
}

function token(Session $session, string $apiKey): Response
{
    if ($apiKey === '') {
        return json(['error' => 'X-Api-Key header missing'], 400);
    }
    try {
        return json(['access_token' => $session->bearerTokenFor($apiKey)]);
    } catch (Exception $e) {
        return json(['error' => $e->getMessage()], 502);
    }
}

/** @param array<string,mixed> $data */
function json(array $data, int $status = 200): Response
{
    return new Response($status, [['Content-Type', 'application/json']],
        (string) json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
}

/**
 * The session this app needs. $more is for tests.
 *
 * @param array<string,mixed> $more
 */
function session(string $identity, string $tenant, string $service, string $secret, array $more = []): Session
{
    $identity = rtrim($identity, '/');
    return new Session($identity, $more + [
        'login_url'     => "$identity/$tenant/$service/login",
        'logout_url'    => "$identity/$tenant/$service/logout",
        'tenant'        => $tenant,
        'service_name'  => $service,
        'code_handoff'  => true,                 // exchange ?_code= for a JWT
        'client_secret' => $secret,              // sent as X-Client-Secret
        'cookie_name'   => "{$service}_session", // this host's own cookie; no guests: always log in
    ]);
}
