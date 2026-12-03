<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Invites people into a workspace on solis-identity
 * (/api/tenants/<code>/invitations): the way a tenant_admin gets an existing
 * account, or a new one, into their workspace and its applications. The
 * counterpart of the Ruby gem's Solis::Session::InvitationsClient.
 *
 * An invitation is an offer, not a grant: identity mails a link, and the
 * membership and app roles exist only once the person signs in with the
 * address it was sent to, verified.
 *
 * Authorisation is the role of the key's owning account: a tenant_admin of the
 * workspace, or a super_admin. Identity's own rules apply; a refusal is an
 * InvitationsException with the HTTP status as its code and identity's reason:
 * invitations switched on, seats left, a mail server, the app part of the
 * workspace, roles in its vocabulary, the inviter holding the app roles they
 * give (unless they own the workspace), and only the owner offering
 * tenant_admin.
 *
 *   $invitations = new InvitationsClient('https://identity.example.com', getenv('SOLIS_ADMIN_API_KEY'));
 *   $invitations->invite('kadoc', 'jane@example.com', ['app_roles' => ['todo' => ['editor']]]);
 */
final class InvitationsClient
{
    private string $baseUrl;
    private string $apiKey;
    private int $timeout;

    /** @var callable(string,string,array,?string):array{0:int,1:string}|null */
    private $transport;

    /**
     * @param array{mountpoint?:string, timeout?:int, transport?:callable} $options
     *   transport is a test seam: fn(method, url, headers[], body): [status, body]
     */
    public function __construct(string $identityBase, string $apiKey, array $options = [])
    {
        if (trim($identityBase) === '') {
            throw new Exception('identityBase is required');
        }
        if (trim($apiKey) === '') {
            throw new Exception('apiKey is required');
        }
        $mp = trim($options['mountpoint'] ?? '', '/');
        $this->baseUrl   = rtrim($identityBase, '/') . ($mp === '' ? '' : '/' . $mp);
        $this->apiKey    = $apiKey;
        $this->timeout   = (int) ($options['timeout'] ?? 10);
        $this->transport = $options['transport'] ?? null;
    }

    /**
     * Invites $address into workspace $tenant. 'roles' are workspace roles
     * ('user' is always included; 'tenant_admin' only from the owner);
     * 'app_roles' maps an application to its roles; 'context' (JSON data, at
     * most 2 KB) comes back on identity's events feed when it is accepted.
     * Returns the invitation record (id, status, expires_at, …).
     *
     * @param array{roles?:array<int,string>, app_roles?:array<string,array<int,string>>, context?:array<string,mixed>} $options
     * @return array<string,mixed>
     */
    public function invite(string $tenant, string $address, array $options = []): array
    {
        $body = [
            'address'   => $address,
            'roles'     => array_values($options['roles'] ?? ['user']),
            'app_roles' => (object) ($options['app_roles'] ?? []),
        ];
        if (array_key_exists('context', $options)) {
            $body['context'] = $options['context'];
        }
        return $this->request('POST', $this->path($tenant), (string) json_encode($body), 201);
    }

    /**
     * The workspace's invitations: ['invitations' => [...], 'seats_used', 'limit', 'enabled'].
     *
     * @return array<string,mixed>
     */
    public function list(string $tenant): array
    {
        return $this->request('GET', $this->path($tenant), null);
    }

    /** Revokes a pending invitation. True when it happened. */
    public function revoke(string $tenant, string $id): bool
    {
        return ($this->request('DELETE', $this->path($tenant) . '/' . rawurlencode($id), null)['revoked'] ?? false) === true;
    }

    private function path(string $tenant): string
    {
        if (trim($tenant) === '') {
            throw new Exception('tenant is required');
        }
        return $this->baseUrl . '/api/tenants/' . rawurlencode($tenant) . '/invitations';
    }

    /** @return array<string,mixed> */
    private function request(string $method, string $url, ?string $body, int $expect = 200): array
    {
        $headers = ['Authorization: ApiKey ' . $this->apiKey, 'Accept: application/json'];
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
        }
        [$status, $respBody] = $this->send($method, $url, $headers, $body);
        $decoded = json_decode($respBody, true);
        if ($status !== $expect) {
            $reason  = is_array($decoded) && is_string($decoded['error'] ?? null) ? $decoded['error'] : null;
            $message = is_array($decoded) && is_string($decoded['message'] ?? null) ? $decoded['message'] : substr($respBody, 0, 200);
            throw new InvitationsException("Invitations $method failed ($status): $message", $status, $reason);
        }
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<int,string> $headers
     * @return array{0:int,1:string}
     */
    private function send(string $method, string $url, array $headers, ?string $body): array
    {
        if ($this->transport !== null) {
            return ($this->transport)($method, $url, $headers, $body);
        }
        $ch = curl_init($url);
        $opts = [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT        => $this->timeout,
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);
        $resp = curl_exec($ch);
        if ($resp === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new InvitationsException("Invitations request failed: $err");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return [$status, (string) $resp];
    }
}
