<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * "Signed in, but no access here": why a person with a valid session cannot
 * use this application, and where they can ask for access. The counterpart of
 * the Ruby gem's Solis::Session::AccessState; used by Session when it is built
 * with 'access_state' => true.
 *
 * The reasons follow solis-identity's own refusals:
 *   not_a_member     the account has no membership in this workspace
 *   no_role          a member, without a role on this application
 *   other_workspace  a member of this workspace, but the session looks through
 *                    another one: switching workspace is enough
 *
 * A state is an array with the gem's keys: reason, message, tenant,
 * application, session_tenant, sub, email, request_access_url.
 */
final class AccessState
{
    public const MESSAGES = [
        'not_a_member'    => 'Your account is not a member of this workspace.',
        'no_role'         => 'Your account has no access to this application.',
        'other_workspace' => 'You are signed in to another workspace. Switch to this one to continue.',
    ];

    /**
     * The state for a verified session $payload (audience not checked) that
     * cannot use $application in workspace $tenant (the service's configured
     * one, else the session's). Null when it is not a person's session.
     *
     * @param array<string,mixed>|null $payload
     * @return array<string,mixed>|null
     */
    public static function forSession(
        ?array $payload,
        ?string $application,
        ?string $tenant = null,
        ?string $requestAccessUrl = null,
        ?string $returnTo = null
    ): ?array {
        if ($payload === null || (string) ($payload['typ'] ?? '') !== 'session') {
            return null;
        }
        $tokenTenant = (string) ($payload['tenant'] ?? '');
        $here        = $tenant ?? $tokenTenant;
        if ($here !== '' && $here !== $tokenTenant) {
            $tenants = array_map('strval', (array) ($payload['tenants'] ?? []));
            $reason  = in_array($here, $tenants, true) ? 'other_workspace' : 'not_a_member';
        } else {
            $reason = ($payload['tenant_member'] ?? false) === true ? 'no_role' : 'not_a_member';
        }
        return self::build($reason, $payload, $application, $here, $requestAccessUrl, $returnTo);
    }

    /**
     * The state for an authenticated request whose token holds no role on
     * $application (a token_exchange project answers a non-member with a token
     * without roles). Null when the person has access, is a calling
     * application, or a super_admin.
     *
     * @param array<string,mixed> $payload
     * @return array<string,mixed>|null
     */
    public static function forToken(
        array $payload,
        ?string $application,
        ?string $tenant = null,
        ?string $requestAccessUrl = null,
        ?string $returnTo = null
    ): ?array {
        if ($application === null || $application === '') {
            return null;
        }
        if (str_starts_with((string) ($payload['sub'] ?? ''), 'app:')) {
            return null;
        }
        if (in_array('super_admin', array_map('strval', (array) ($payload['roles'] ?? [])), true)) {
            return null;
        }
        $mine   = (array) (((array) ($payload['app_roles'] ?? []))[$application] ?? []);
        $here   = $tenant ?? (string) ($payload['tenant'] ?? '');
        $member = ($payload['tenant_member'] ?? false) === true
            && ($here === '' || $here === (string) ($payload['tenant'] ?? ''));
        if ($member && $mine !== []) {
            return null;
        }
        return self::build($member ? 'no_role' : 'not_a_member', $payload, $application, $here, $requestAccessUrl, $returnTo);
    }

    /**
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    public static function build(
        string $reason,
        array $payload,
        ?string $application,
        ?string $tenant,
        ?string $requestAccessUrl = null,
        ?string $returnTo = null
    ): array {
        $tenant = ($tenant ?? '') === '' ? null : $tenant;
        $email  = isset($payload['email']) ? (string) $payload['email'] : null;
        return [
            'reason'             => $reason,
            'message'            => self::MESSAGES[$reason],
            'tenant'             => $tenant,
            'application'        => $application,
            'session_tenant'     => isset($payload['tenant']) ? (string) $payload['tenant'] : null,
            'sub'                => $payload['sub'] ?? null,
            'email'              => $email,
            'request_access_url' => self::requestAccessUrl($requestAccessUrl, [
                'tenant' => $tenant, 'application' => $application, 'reason' => $reason,
                'email' => $email, 'return_to' => $returnTo,
            ]),
        ];
    }

    /**
     * Fills a template such as "https://intranet.example.org/access?ws={tenant}&app={application}".
     * Placeholders {tenant} {application} {reason} {email} {return_to}, each
     * URL-encoded. Null without a template.
     *
     * @param array<string,?string> $values
     */
    public static function requestAccessUrl(?string $template, array $values): ?string
    {
        if ($template === null || trim($template) === '') {
            return null;
        }
        return (string) preg_replace_callback(
            '/\{(tenant|application|reason|email|return_to)\}/',
            static fn (array $m): string => rawurlencode((string) ($values[$m[1]] ?? '')),
            $template
        );
    }

    /**
     * The 403 body for a JSON client, the same keys as the gem's.
     *
     * @param array<string,mixed> $state
     */
    public static function json(array $state): string
    {
        return (string) json_encode([
            'error'              => 'no_access',
            'reason'             => $state['reason'],
            'message'            => $state['message'],
            'tenant'             => $state['tenant'],
            'application'        => $state['application'],
            'request_access_url' => $state['request_access_url'],
        ], JSON_UNESCAPED_SLASHES);
    }

    /**
     * The 403 page for a browser: what is wrong, and the ways on.
     *
     * @param array<string,mixed> $state
     */
    public static function html(array $state, ?string $launcherUrl, ?string $logoutUrl): string
    {
        $h = static fn (mixed $s): string => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $actions = '';
        if (!empty($state['request_access_url'])) {
            $actions .= '<a class="primary" href="' . $h($state['request_access_url']) . '">Request access</a>';
        }
        if ($launcherUrl) {
            $actions .= '<a href="' . $h($launcherUrl) . '">Your applications</a>';
        }
        if ($logoutUrl) {
            $actions .= '<a href="' . $h($logoutUrl) . '">Sign in with another account</a>';
        }
        if ($state['reason'] === 'other_workspace') {
            $hint = 'Use the workspace switcher to move to <strong>' . $h($state['tenant']) . '</strong>.';
        } elseif (!empty($state['request_access_url'])) {
            $hint = 'An administrator of the workspace can give you access.';
        } else {
            $hint = 'Ask an administrator of <strong>' . $h($state['tenant']) . '</strong> to give you access.';
        }
        $who = empty($state['email']) ? '' : ' You are signed in as <strong>' . $h($state['email']) . '</strong>.';

        return '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . "\n<title>No access</title>\n"
            . '<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;line-height:1.5}'
            . '.actions a{display:inline-block;margin:.25rem .5rem .25rem 0;padding:.5rem 1rem;border:1px solid #888;border-radius:.375rem;text-decoration:none;color:inherit}'
            . ".actions a.primary{background:#1a4f8a;border-color:#1a4f8a;color:#fff}</style>\n"
            . '<h1>No access to ' . $h($state['application']) . "</h1>\n"
            . '<p>' . $h($state['message']) . $who . "</p>\n"
            . '<p>' . $hint . "</p>\n"
            . '<p class="actions">' . $actions . "</p>\n";
    }
}
