<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Typed, read-only view over a verified JWT payload. Mirrors the claim shape
 * solis-identity's ProfileEngine emits (tenant, roles, app_roles, plus any
 * resolver-injected claims such as fee_paid).
 */
final class Claims
{
    /** @param array<string,mixed> $claims */
    public function __construct(private array $claims)
    {
    }

    public function subject(): string
    {
        return (string) ($this->claims['sub'] ?? '');
    }

    public function email(): string
    {
        return (string) ($this->claims['email'] ?? '');
    }

    public function name(): string
    {
        return (string) ($this->claims['preferred_username'] ?? $this->claims['name'] ?? '');
    }

    public function tenant(): string
    {
        return (string) ($this->claims['tenant'] ?? '');
    }

    public function application(): string
    {
        return (string) ($this->claims['application'] ?? '');
    }

    /** @return string[] */
    public function roles(): array
    {
        return array_map('strval', (array) ($this->claims['roles'] ?? []));
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles(), true);
    }

    public function isSuperAdmin(): bool
    {
        return $this->hasRole('super_admin');
    }

    /**
     * Roles the user holds within a given application (app_roles[$app]).
     *
     * @return string[]
     */
    public function appRoles(string $app): array
    {
        $map = (array) ($this->claims['app_roles'] ?? []);
        return array_map('strval', (array) ($map[$app] ?? []));
    }

    public function hasAppRole(string $app, string $role): bool
    {
        return in_array($role, $this->appRoles($app), true);
    }

    /** @return string[] */
    public function groups(): array
    {
        $raw = $this->claims['groups'] ?? [];
        // Keycloak sends one comma-separated string.
        $list = is_string($raw) ? explode(',', $raw) : (array) $raw;
        return array_values(array_filter(array_map(static fn ($g): string => trim((string) $g), $list),
            static fn (string $g): bool => $g !== ''));
    }

    /** The workspace's name for people. */
    public function tenantName(): string
    {
        return (string) ($this->claims['tenant_name'] ?? '');
    }

    /** @return array<string,mixed> app_name, primary_color, secondary_color, logo_url */
    public function branding(): array
    {
        return (array) ($this->claims['branding'] ?? []);
    }

    /** True when the account may create API keys. */
    public function apiKeysEnabled(): bool
    {
        return ($this->claims['api_keys_enabled'] ?? false) === true;
    }

    /**
     * Membership / fee status projected by the registry via the :kv resolver.
     * Absent claim (registry silent / unpaid) → false.
     */
    public function feePaid(): bool
    {
        return ($this->claims['fee_paid'] ?? false) === true;
    }

    /**
     * Every workspace the subject belongs to — `tenant()` is only the one the
     * session is looking through.
     *
     * @return string[]
     */
    public function tenants(): array
    {
        return array_values(array_map('strval', (array) ($this->claims['tenants'] ?? [])));
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->claims[$key] ?? $default;
    }

    /** @return array<string,mixed> */
    public function all(): array
    {
        return $this->claims;
    }
}
