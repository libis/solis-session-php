# solis-session-php

PHP client for solis-identity. The PHP counterpart of the
Ruby `solis-session` middleware: it validates the shared `solis_session`
RS256 JWT (from the cookie or a `Bearer` header) against solis-identity's JWKS
and exposes the claims as typed accessors.

Intended for deployments where every app lives under one registrable domain
(`*.example.com`), so the `solis_session` cookie is already present on each
request — this library only has to **verify** it, never mint anything.

## Why no dependencies

RS256 verification and the JWK→PEM reconstruction are implemented directly on
PHP's built-in `ext-openssl`, so the package has **zero runtime Composer
dependencies**. It works the moment the files are on disk — no `composer
install` needed in production. `firebase/php-jwt` is deliberately *not* used;
the algorithm is pinned to RS256 and never read from the token header, so
`alg:none` / HS256 confusion attacks don't apply.

## Install

```bash
composer require solis/session-php
# or vendor the src/ directory directly and use tests/bootstrap.php's PSR-4 fallback
```

Requires PHP ≥ 8.1 with `ext-openssl`, `ext-json` and `ext-curl`.

## Usage

```php
use Solis\Session\Session;

$session = Session::fromIdentityBase('https://identity.example.com', [
    'service_name' => 'intranet',      // this app's slug: token aud must contain it; guest-role lookup
    'mountpoint'   => '',              // only if identity is under a path, e.g. '_'
    'cache_dir'    => sys_get_temp_dir(), // JWKS on-disk cache (optional)
    'jwks_ttl'     => 3600,            // JWKS cache lifetime, seconds
]);

$claims = $session->authenticate();    // Solis\Session\Claims, or null

if ($claims === null) {
    // 401 for XHR/JSON, else 302 → https://identity.example.com/<tenant>/login?return_to=…
    $session->requireLogin();
}

// Tenant-level gate (name every role that may pass, super_admin included):
$session->requireRole(['tenant_admin']);

// Per-application working-group authorization:
if (!$claims->hasAppRole('intranet', 'content-editor')) {
    http_response_code(403);
    exit;
}

// Membership/fee status projected by the registry via the :kv resolver:
if (!$claims->feePaid()) { /* soft-lock member-only content */ }
```

### The whole request: `protect()`

What the Ruby middleware and the Nuxt module do for every request, as one call at the top of a
front controller:

```php
$claims = $session->protect();   // sends the login redirect, 401, 403 or lobby trip itself
```

`handle()` is the same without sending: it returns a `Solis\Session\Response` (`status`,
`headers`, `body`), or null to go on, for a framework with a response object of its own. The
features below work through these two; `authenticate()`, `requireLogin()` and the rest stay for
doing it by hand.

| Option | Default | |
| --- | --- | --- |
| `skip_paths` | `[]` | Path prefixes left alone |
| `on_failure` | `redirect` | `halt_401` for an API. XHR and JSON clients always get 401 |
| `default_app_role` | none | Let guests in with this role; `true` takes the one identity advertises for the service. Unlike in Ruby and Nuxt it is not looked up unless asked: without `cache_dir` that is a call per request |
| `login_url`, `logout_url` | derived | |
| `identity_public_url` | identity's base | Identity as browsers reach it, when the base is an internal address |
| `cookie_name` | `solis_session` | |
| `debug` | off | Log why a request was not authenticated; also `SOLIS_SESSION_DEBUG=1`. Never the token itself |

Helpers: `requireAppRole([...])`, `hasAppRole(...)`, `appRoles()`, `isGuest()`,
`authorize($action, $resource)` and `policyDecision()` (options `opa_url`, `policy_fail`,
`policy_timeout_ms`), `logout()`, and `navbar()`, which returns identity's navbar as HTML to print.

### solis-lobby gate (`lobby`)

```php
$session = Session::fromIdentityBase('https://ident.libis.be', [
    'service_name' => 'intranet',
    'cache_dir'    => '/var/cache/intranet',
    'lobby'        => ['url' => 'https://ident.libis.be/_lobby', 'issuer' => 'https://ident.libis.be'],
]);
$claims = $session->protect();
// or by hand, after the login check:
// $session->requireLobby();
```

Sends a browser through the lobby once per login session per service. `url` is the lobby as the
browser reaches it; `issuer` must equal the lobby's `LOBBY_ISSUER`; `service_name` is required. The
service has to be on a host under the lobby's `LOBBY_COOKIE_DOMAIN`. Set `cache_dir`: without it
every page load fetches the lobby's keys.

Only page loads (GET/HEAD, HTML) of a person signed in by cookie are ever redirected. **It fails
open** on every doubt (lobby down, keys unreachable, no `sid`, a loop, any error) and logs why: it
is a notice board, not a lock. Other `lobby` keys: `jwks_url`, `health_url`, `enabled` (also
`SOLIS_LOBBY_ENABLED=false`), `max_redirects` (5), `cookie_name`, `jwks_ttl` (3600), `health_ttl`
(30), `health_timeout_ms` (300).

### Data endpoints: `anonymous` and `bearer_only`

```php
$session = Session::fromIdentityBase('http://identity:9898', [
    'service_name' => 'libis-pc4f', 'tenant' => 'libis', 'identity_public_url' => 'https://ident.libis.be',
    'anonymous' => true, 'bearer_only' => true,
]);
$session->protect();
$decision = $session->authorize('read', ['type' => 'asset']);
```

- `anonymous`, the open lane: no token is nobody (`isAnonymous()`, no role, never the guest role),
  and policy decides what nobody may have. An Authorization header that does not hold is a 401.
- `bearer_only`, the protected lane: cookies are never read, and an `ApiKey` is a 401 whose JSON
  names identity's token route (`token_url`).

Scripts trade their key with `BearerClient`, which retries once on a 401:

```php
$client = Solis\Session\BearerClient::discover('https://data.example/kadoc/todo', getenv('SOLIS_API_KEY'));
$lists  = json_decode($client->get('https://data.example/kadoc/todo/todo_lists')['body'], true);
```

From the shell, `bin/solis-token` prints the Bearer (see [solis-token](#solis-token-an-api-key-in-a-bearer-token-out)):

```bash
curl -H "Authorization: Bearer $(vendor/bin/solis-token --endpoint https://data.example/kadoc/todo)" https://data.example/kadoc/todo/todo_lists
```

### Signing in where the shared cookie does not reach

- `code_handoff` (with `client_secret`): an application on another registrable domain. Identity
  sends the browser back with a one-time `_code`, traded for a token kept in `cookie_name` on this
  host. Also `exchange_url`, `cookie_domain`, `cookie_secure` (`auto`), `cookie_samesite`,
  `cookie_max_age`, `max_redirects` (a loop ends in a 508).
- `app_cookie`: an application beside others on one host, with its own token in a cookie scoped to
  its own path. `signInUrl()` (`/_login?next=…`) and `signOutUrl()` (`/_logout`); needs
  `service_name`, `tenant` and, behind a proxy, `public_url`. Route both paths to the front controller.

Other options: `tenant` (the workspace this service is bound to; default the token's),
`token_exchange` and `token_url` (below), `leeway` (clock skew, default 60 s).

`$session->bearerTokenFor($apiKey)` trades a SOLIS API key for a short-lived Bearer token for
this service, at `POST /<tenant>/<service_name>/auth/token`, for calling other SOLIS services as
a machine identity. Cached until 30 s before it expires; across PHP-FPM requests too when
`cache_dir` is set (files written 0600, named by a hash).

### Applications with a token of their own (`token_exchange`)

An application whose token format in solis-identity is `bearer` or `bff` (every workspace
project, a data API) is left out of the shared `solis_session`: its audience and roles are not
in it, so the cookie stays small. With `'token_exchange' => true` (needs `service_name`):

- a `solis_session` cookie that does not name the service is verified as identity's session
  (signature, expiry, `typ: "session"`), traded at `POST /<tenant>/<service_name>/auth/token`
  for the service's own token, and `authenticate()` returns that token's Claims. One exchange
  per session (`sid`) until shortly before the token or the session expires; set `cache_dir`
  so this holds across requests;
- an `Authorization: ApiKey <key>` header is traded the same way. A key identity refuses falls
  back to the session cookie;
- an `Authorization: Bearer` header is used as it comes.

Identity answers a member without a role on the project, or someone from another workspace,
with a token naming them and no roles. A refused exchange is no session (`authenticate()`
returns null) and is logged with `error_log`.

```php
$session = Session::fromIdentityBase('https://identity.example.com', [
    'service_name' => 'k7m2qx4-p8f2', 'tenant' => 'k7m2qx4',
    'token_exchange' => true, 'cache_dir' => sys_get_temp_dir(),
]);
```

### Links behind Traefik: `ForwardedBaseUrl`

One container can serve several base URLs. Traefik strips the external prefix and passes
`X-Forwarded-Prefix`, `-Host` and `-Proto`; `ForwardedBaseUrl` believes them only from a trusted
proxy (default loopback and the private ranges) and otherwise returns the fallback, or null:

```php
$fwd  = new Solis\Session\ForwardedBaseUrl('https://solis.libis.be/libis/car');
$base = $fwd->baseUrl();                        // "https://libis.solis.be/car" behind Traefik
$self = Solis\Session\ForwardedBaseUrl::join($base, 'ex/cars/1');
$fwd->prefix();                                 // "/car": strip it before routing
```

### Claims accessors

| Method | Returns |
| --- | --- |
| `subject()`, `email()`, `name()` | identity basics |
| `tenant()`, `application()` | active tenant / app slugs |
| `roles()`, `hasRole($r)`, `isSuperAdmin()` | tenant roles |
| `appRoles($app)`, `hasAppRole($app,$r)` | per-application roles (working groups) |
| `groups()` | groups claim (a list, or Keycloak's comma-separated string) |
| `tenantName()`, `branding()`, `apiKeysEnabled()` | the workspace's name and branding; may create API keys |
| `feePaid()` | registry `fee_paid` projection (absent → false) |
| `get($key, $default)`, `all()` | raw claim access |

### Writing to the KV claim store

Reading KV values needs no client — they arrive as JWT claims (via the identity
server's `:kv` resolver) and are exposed by `Claims` (e.g. `$claims->feePaid()`).
To *write* a value (e.g. a membership app pushing fee status), use `KvClient`.
It authenticates with a scoped SOLIS **API key** (scope `kv:<namespace>` or
`kv:*`), not the session cookie — a KV push is a privileged operation at a
different trust level than a user session.

```php
use Solis\Session\KvClient;

$kv = new KvClient('https://identity.example.com', getenv('SOLIS_KV_API_KEY'));

$kv->set('fee_paid', 'acme', true);      // ['ok' => true, ...]
$kv->delete('fee_paid', 'acme');         // ['ok' => true, 'deleted' => true]
```

A non-200 throws `Solis\Session\Exception` with the status and body (401 bad
key, 403 wrong scope, 400 bad value/component). There is deliberately no `get()`
— the KV is a projection, not a query API; reads come back as token claims.

### Reading and writing user attributes

Attributes are the counterpart to KV, and the difference is what reaches a
token. A KV value is projected into the JWT at issuance, so you write it here
and read it back off `Claims`. An attribute **never enters a token at all** — so
`AttributesClient` reads as well as writes, and a value can change without
anyone reissuing a session.

Use attributes for what an app wants to *know* about a person (preferences,
profile extras, an external record id); use KV for what the platform needs to
*decide* with (entitlements that gate access).

```php
use Solis\Session\AttributesClient;

$attrs = new AttributesClient('https://identity.example.com', getenv('SOLIS_ATTRS_API_KEY'));

$attrs->all('jane@example.com');                 // ['orcid' => '0000-…']
$attrs->get('jane@example.com', 'orcid');        // '0000-…'  (null if absent)
$attrs->set('jane@example.com', 'seats', 5);
$attrs->merge('jane@example.com', ['a' => 1, 'b' => null]);   // null deletes 'b'
$attrs->replace('jane@example.com', ['only' => 'this']);      // replaces the hash
$attrs->delete('jane@example.com', 'seats');
$attrs->clear('jane@example.com');
```

In a request the email comes off the validated session, so the common call is:

```php
$attrs->forClaims($session->claims());   // [] when there is no session
```

Scopes are `attributes:read`, `attributes:write`, or `attributes:*`; a write
scope implies read. The key's own account bounds its reach — unless it belongs
to a super_admin, it only sees users in its owner's workspace.

`get()` returns `null` for a key that is not set (the server answers 404, which
keeps "not set" distinct from "set to null" — use `all()` and
`array_key_exists()` when you need to tell them apart). Any other non-200 throws
`Solis\Session\Exception`, with the HTTP status as the exception code.

### Authorizing with policy (OPA)

Roles answer "who is this person"; policy answers "may they do *this* to *that*".
Policies are authored in solis-identity and shipped to an OPA sidecar as a bundle; this
library only asks the question. Mirrors `Solis::Session::PolicyClient` in the Ruby gem.

```php
$policy = new Solis\Session\PolicyClient('http://opa:8181', ['service_name' => 'dam']);
// Bound to one workspace? Add 'tenant' => 'kadoc': workspace roles and membership then
// count only for tokens of that workspace, as the gem does with the middleware's :tenant.

$claims = $session->authenticate();               // null for a guest
$d = $policy->authorize($claims, 'update', ['type' => 'asset', 'owner' => $asset->owner]);

if ($d->deny()) {
    http_response_code(403);
    exit($d->reason() ?? 'Forbidden');
}
```

Guest-mode services can ask without a token at all:

```php
$d = $policy->authorizeGuest('visitor', 'kadoc', 'read', ['type' => 'asset']);
```

**It fails closed.** An unreachable, slow or unparseable sidecar refuses the request — the
inverse of solis-lobby, which must fail open because it is a UX gate. `'fail' => 'open'`
exists for deployments that need it and logs a warning when constructed.

**OPA never sees the token.** `Session` has already validated it; this sends claim *values*
as plain JSON, never a credential.

`input.user` carries exactly the keys the Ruby gem sends, because policies generated by
solis-identity read them: `sub`, `email`, `tenant`, `tenants`, `authenticated`,
`tenant_member`, `roles`, `roles_by_application`, `groups`, `entitlements`, `scopes`,
`principals`.

- `roles` is platform roles plus **this** service's application roles, flattened. Workspace
  roles count only in the token's own workspace: with `tenant` set to another one, a
  `tenant_admin` from elsewhere is no `tenant_admin` here.
- `roles_by_application` is the per-application map from the `app_roles` claim, for a rule
  that deliberately reaches into another application.
- The application asking is `input.context.service`, not a property of the user.
- `principals` is what a record's solis-acl grants are matched against: `anyone`,
  `authenticated`, `sub:<sub>`, `group:<g>`, `entitlement:<e>`, and `tenant:<slug>` only when
  `tenant_member` is true (and `tenant` is unset or the same workspace). A guest has
  `["anyone"]`. A calling application (a service token, `sub: app:<slug>`) has
  `["anyone", "app:<slug>"]`: it acts through grants that name it, never as a person.

It has the same shape for a guest as for an authenticated user — `sub` null,
`authenticated` false, `tenant_member` false, `tenants` empty, and the guest role in
`roles` — so a rule reading `"visitor" in input.user.roles` needs no special case.

Note `tenant_member`: `input.user.tenant` is the workspace the *session* points at, not
proof of membership. Test the flag, not the slug.

A `Decision` exposes `allow()`, `reason()`, `denyLayers()`, `allowLayers()`, `filters()`,
`allowedFields()`, `deniedFields()` and `absentFields()`.

#### Listings: `filters()`

A listing cannot ask "may I read assets", so it asks with no resource and builds its query
from `$d->filters()`, a `Filters` object: `visible = OR(allow clauses) AND NOT OR(deny clauses)`.

```php
$f = $policy->authorize($claims, 'read', [], [], listing: true)->filters();

if (!$f->isUsable()) {            // a restriction could not be expressed — do not list
    http_response_code(503);
    exit;
}
if ($f->isNone()) { /* nothing is visible: an empty listing is the correct answer */ }
$rows = $repo->where($f->allow(), $f->deny());
if (!$f->isComplete()) { /* some allow rule could not be expressed: say the list may be partial */ }
```

`listing: true` says the request carries no record, so the record fields the policy
references are absent by design and not logged as drift.

Absent, malformed and refused filters are **unusable**, never "unrestricted". An incomplete
*allow* side only costs rows; an incomplete *deny* side would list refused rows, so it makes
the whole set unusable.

### Managing user accounts

`UsersClient` covers the account lifecycle itself — create, update, suspend,
rename, remove — where `AttributesClient` reads and writes data *inside* an
account that already exists. The two are easy to confuse: this client cannot
touch attributes, and `AttributesClient` cannot create or delete a user.

Authorisation differs too. KV and attributes go by the key's **scopes**; here
what counts is the **role of the key's owning account**: `super_admin` or
`tenant_admin`. A `tenant_admin` key only reaches users holding a membership in
its own tenant and can never grant `super_admin`; `delete()` additionally
requires `super_admin`.

```php
use Solis\Session\UsersClient;

$users = new UsersClient('https://identity.example.com', getenv('SOLIS_USERS_API_KEY'));

$users->create('jane@example.com', 'Jane Doe');   // invited + welcome mail
$users->find('jane@example.com');                 // array, or null if no such account
$users->list(['tenant' => 'libis', 'application' => 'todo', 'status' => 'active']); // members
$users->update('jane@example.com', ['name' => 'Jane R. Doe']);
$users->disable('jane@example.com');              // keeps everything; enable is a flip
$users->enable('jane@example.com');
$users->invite('jane@example.com');               // re-send the set-password mail
$users->renew('jane@example.com');                // re-date from its account profile
$users->changeEmail('jane@example.com', 'jane.doe@example.com');
$users->delete('jane@example.com');               // true (to trash, restorable)
```

`create()` without a `password` provisions the account as `invited` and identity
mails a set-password link, so the application never handles a password. Passing
one creates an already-active account. The name doubles as a login handle for
applications configured that way, so it must be unique platform-wide.

`update()` is a **partial** update: a call naming only `name` changes only the
name. It takes `name`, `roles`, `app_roles`, `api_keys_enabled`, `password`,
`account_profile` and `expires_at`; roles and app_roles apply to one membership
(the key's own tenant, or `tenant` for a super_admin), leaving other memberships
alone. The address and the status are not updatable there — `changeEmail()` also
notifies the old address, and `enable()`/`disable()` guard against locking
yourself out, so sending those fields throws rather than being silently ignored.

### Getting a user into a workspace and an application

Situation: in production a person has an account in solis-identity, but no membership in workspace `kadoc`, or no role on the application `todo` there. Access lives in solis-identity, in the account's `memberships[<workspace>]` entry (`roles` and `app_roles`). This library only reads the result from the token: it cannot grant anything, and neither can a service token.

#### What the application sees until then

The shared `solis_session` names in `aud` only the applications the person may use in the session's workspace: those they hold an app role for, those open to every member (core apps such as the workbench), and, for a `tenant_admin`, those open to tenant admins. For an application that is not among them:

| Request | Result |
|---|---|
| Browser page, no guest role | With `service_name` set, the token fails the audience check and `authenticate()` returns null; `requireLogin()` redirects to the workspace's login. Identity does not send the person back. A shared-cookie app's login page sends a signed-in user to identity's home (the launcher, where the app is not listed). A cross-domain app (one-time-code handoff) gets a 403 page: *"Your account is not a member of this workspace."* or *"Your account has no access to this application. Ask an administrator for a role on it."* |
| XHR / JSON client | `requireLogin()` answers `401 {"error":"Unauthorized"}`, not 403. |
| App with a guest role | `authenticate()` returns null, as for an anonymous visitor: the app cannot tell the two apart. |
| Member, app open to members, no app role | `authenticate()` returns Claims with no role for this app: `hasAppRole()` is false. |
| `token_exchange` app (a project) | Identity answers a non-member or a member without a role with a token naming them and no roles (`tenant_member: false` for a non-member). Claims with no roles, and policy sees `authenticated` and `sub:<id>` but no `tenant:<code>` principal. |


#### Telling "no access" apart: `access_state` (opt-in)

Off by default, which keeps the behaviour above. With `'access_state' => true`, `Session` checks a token that fails the audience check as identity's session (signature, expiry, `typ: "session"`). When the session is valid, the person is signed in but has no access here:

- `access()` says why: an array with `reason` (`not_a_member`, `no_role`, or `other_workspace`: a member whose session looks through another workspace), `message`, `tenant`, `application`, `email` and `request_access_url`. `hasNoAccess()` is the boolean.
- `requireLogin()`, `requireRole()` and `requireAppRole()` answer 403 instead of a login redirect or a 401: JSON `{"error":"no_access","reason":…}` for XHR/JSON clients, else a page saying why, with links to **Request access** (with `access_request_url`), **Your applications** (identity's launcher) and **Sign in with another account**. Call `denyAccess()` to send that answer yourself, or render your own page from `access()`.
- For an authenticated request whose token holds no role here (a `token_exchange` project) `access()` says why, and nothing is blocked.

No token, an unverifiable token, or another application's token have no access state.

```php
$session = Session::fromIdentityBase('https://identity.example.com', [
    'service_name' => 'todo', 'access_state' => true,
    // optional: your own request form; {tenant} {application} {reason} {email} {return_to}
    'access_request_url' => 'https://intranet.example.org/access?ws={tenant}&app={application}&back={return_to}',
]);
if ($session->authenticate() === null) {
    $session->requireLogin();   // 403 "no access" page for a signed-in non-member, else the login redirect
}
```

#### Who can grant it, and where

| Who | Person not yet a member of the workspace | Member without a role on the app |
|---|---|---|
| **tenant_admin** of that workspace | **Invite them.** UI: the workspace's Members card (*Invite*). API: `POST /api/tenants/<code>/invitations` with `{"address": "...", "roles": ["user"], "app_roles": {"todo": ["editor"]}}`. A tenant_admin cannot add an existing account directly: `GET`/`PATCH /api/users/<ref>` answer 403 *"User is not a member of '<code>'"*, and `POST /api/users` answers 409 because the address exists. | UI: `/users/<ref>/edit`, *Memberships & roles*, or bulk *Add membership* on `/users`. API: `PATCH /api/users/<ref>` with `{"app_roles": {...}}`. |
| **super_admin** | Add the membership directly. UI: `/users/<ref>/edit` or bulk memberships on `/users`. API: `PATCH /api/users/<ref>` with `{"tenant": "kadoc", "roles": ["user"], "app_roles": {"todo": ["editor"]}}`. Inviting works too. | The same `PATCH`, naming `tenant`. |
| **Service token** (`sub: app:<slug>`) | Cannot. The admin API needs a person's token or API key with `tenant_admin` or `super_admin`. | Cannot. |
| **The person themself** | Cannot request access in identity. They need an invitation, or an administrator. With `access_request_url` the app can link them to a request form of your own. | Cannot. |

The API calls take `Authorization: ApiKey <key>` (the key of an account holding the role) or `Bearer <session token>`. `<ref>` is the account id (the JWT `sub`) or the address.

Rules worth knowing:

- **An invitation is an offer, not a grant.** It is accepted when the person signs in with the address it was sent to, verified. Acceptance adds the membership and the invited app roles, then re-issues the session into that workspace. It is refused (422/403/429/503, with a `reason`) when invitations are off for the workspace, the seats are used up, no mail server is configured, the app is not one of the workspace's, a role is not in the app's vocabulary, the inviter does not hold the app role themself (unless they own the workspace), or `tenant_admin` is offered by someone other than the owner. `context` (up to 2 KB of JSON) comes back on the events feed, for a service that wants to know when its invitation was accepted.
- **`PATCH /api/users/<ref>` replaces `app_roles` for that membership.** Send the whole map: `{"todo": ["editor"]}` drops a role the person had on `cms` in the same workspace. An empty list removes access to that app. `roles` is replaced the same way, and only a super_admin can hand out `super_admin`.
- **The new role is in the next token, not the current one.** An accepted invitation re-issues the session. After an administrator's change, the person signs in again or switches workspace (`POST /auth/tenant/switch`). A `token_exchange` app sees the change once its cached token for the session expires: identity resolves roles afresh at each exchange.

From PHP, with an administrator's API key, never the visitor's session:

```php
$users = new UsersClient('https://identity.example.com', getenv('SOLIS_ADMIN_API_KEY'));

// tenant_admin key: a MEMBER gets a role. app_roles is replaced: send the whole map.
$jane    = $users->find('jane@example.com');                 // throws, code 403, when not a member
$current = $jane['memberships']['kadoc']['app_roles'] ?? [];
$users->update('jane@example.com', ['app_roles' => ['todo' => ['editor']] + $current]);

// super_admin key: also adds the membership itself.
$users->update('jane@example.com', ['tenant' => 'kadoc', 'roles' => ['user'], 'app_roles' => ['todo' => ['editor']]]);
```

A non-member is invited:

```php
use Solis\Session\InvitationsClient;
use Solis\Session\InvitationsException;

$invitations = new InvitationsClient('https://identity.example.com', getenv('SOLIS_ADMIN_API_KEY')); // tenant_admin's key
try {
    $invitations->invite('kadoc', 'jane@example.com', ['app_roles' => ['todo' => ['editor']], 'context' => ['from' => 'todo']]);
} catch (InvitationsException $e) {
    error_log($e->getCode() . ' ' . $e->reason());   // e.g. 422 role_not_held
}
$invitations->list('kadoc');           // ['invitations' => [...], 'seats_used' => 2, 'limit' => 10, 'enabled' => true]
$invitations->revoke('kadoc', $id);
```

#### Account expiry

An account can carry a named **account profile** — a lifecycle policy defined on
the identity server (`guest`, `staff`, …) that decides when the account stops
working. Identity applies the application's or the workspace's default on
create, so most callers never mention it; pass one to override that.

```php
$users->create('jane@example.com', 'Jane Doe', ['account_profile' => 'guest']);

$users->update('jane@example.com', ['account_profile' => 'guest']);  // re-derive the date
$users->update('jane@example.com', ['expires_at' => '2030-06-15']);  // one-off extension
$users->update('jane@example.com', ['account_profile' => null]);     // never expires
```

The profile decides the policy and materialises a date; an explicit
`expires_at` overrides it for that account only, and wins when a call names
both. Either set to `null` clears the expiry. An unknown profile slug throws
with code 422 rather than silently clearing it.

**Expiry and suspension are separate facts, and `enable()` does not clear an
expiry.** Lifting a suspension must not silently undo a lapse, so an account
that has passed its date stays refused after `enable()` — the record reports
`expired`, and `renew()` is what re-dates it:

```php
$user = $users->find('jane@example.com');
if ($user['expired']) {
    $users->renew('jane@example.com');
}
```

`renew()` counts from now rather than from a creation date already in the past,
and clears an `expired` status. It throws with code 422 (`no_account_profile`)
when the account has no profile to renew *from* — an account given an explicit
`expires_at` is extended with `update()` instead.

#### Password recovery

There is no `resetPassword()`, deliberately. The reset flow's token lifetime,
single-use guarantee, per-address and per-IP rate limits, and the neutral "if
that address exists we sent a mail" response all live on the identity server —
an application that drove it over an API would be reimplementing the parts that
make it safe. Point a "Forgot your password?" link at the tenant-scoped page
instead:

```php
$users->resetUrl('secretariat');
// => "https://identity.example.com/secretariat/auth/reset"
```

The tenant slug applies that tenant's branding to the page and the mail. There
is no `return_to` on this flow — the user comes back through the normal login
route afterwards. For the administrator-side case (a welcome link that expired
or never arrived), `invite()` re-sends it.

`find()` returns `null` for an unknown account (the server answers 404). Any
other non-200 throws `Solis\Session\Exception` with the HTTP status as the
exception code — `409` for a name or address already taken, `422` for invalid
input, `403` when the key's account lacks the role or the user is outside its
tenant.

### Grav

The Grav plugin is a thin wrapper: on each request build a `Session`, map
`app_roles['<app-slug>']` → Grav groups and `feePaid()` → a member group,
record `tenant()` on the Grav account, and call `requireLogin()` for protected
page trees. Page-tree ACLs then use the mapped Grav groups.

## Examples

Each runs with PHP's built-in server against a local solis-identity
(`SOLIS_IDENTITY_URL`, default `http://127.0.0.1:9898`); `tests/ExamplesTest.php`
runs them with tokens it signs itself.

- [`examples/api`](examples/api/app.php) protects a JSON API with one `Session`
  holding both lanes (`anonymous` and `bearer_only`): `/records` readable by
  anyone (a token is optional, a bad one is a 401), `/items` and `/me` for
  Bearer tokens only, with `viewer` / `editor` / `admin` app roles for reading,
  writing and deleting. An API key is refused with the token route to trade it at.

  ```bash
  SOLIS_SERVICE_NAME=todo php -S 127.0.0.1:8083 examples/api/index.php
  curl -H "$(bin/solis-token --endpoint http://127.0.0.1:8083/items --header)" http://127.0.0.1:8083/items
  ```

- [`examples/whoami`](examples/whoami/app.php) is solis-identity's *Who am I?*
  page as an application: identity, roles, app roles, the token's expiry and
  key, branding, every verified claim, the other application tokens in the
  browser (decoded, not verified) and identity's navbar; `/whoami.json` gives
  the claims. Run it on the same host as identity so its `solis_session`
  cookie reaches the page:

  ```bash
  php -S 127.0.0.1:8084 examples/whoami/index.php
  ```

- `examples/policy` decides access **per record with a policy** in OPA,
  not with roles in the code. Each record carries an ACL (its workspace and
  its grants, e.g. `tenant:libis` may read, `sub:u-1` may edit). The app sends
  the caller and the record to OPA and gets back allow or deny with a reason;
  a refusal is `403 {"error":"Forbidden","reason","layers"}`.
  - [`policy/solis/layers/application.rego`](examples/policy/policy/solis/layers/application.rego)
    holds the rules: read, edit and delete by grant; workspace members create;
    an admin of the application manages its own workspace's records; records
    never leave their workspace unless anyone may read them.
  - [`policy/solis/decision.rego`](examples/policy/policy/solis/decision.rego)
    combines layers the way solis-identity's generated bundles do (deny
    overrides, allows add up, a reason for every refusal), so the same app
    works with an identity-managed policy.
  - `compose.yaml` runs OPA beside the app on `127.0.0.1:8181`, reloading the
    policy on every save; `docker compose run --rm test` runs the policy's own
    tests (`tests/`).
  - OPA down means refused: `policy_fail` is closed by default.

  ```bash
  docker compose -f examples/policy/compose.yaml up -d opa
  SOLIS_SERVICE_NAME=todo php -S 127.0.0.1:8088 examples/policy/index.php
  curl http://127.0.0.1:8088/records                         # what anyone may read
  ```

  `docker compose run --rm -e SOLIS_TEST_OPA_URL=http://host.docker.internal:8181 test`
  runs `ExamplesTest::testPolicy` against that OPA (skipped without it).

- [`examples/handoff_test`](examples/handoff_test/README.md) tests identity's
  one-time-code handoff: sign in at identity, come back with a `_code`, trade
  it for this application's own token. Its README says what to set on identity.

  ```bash
  IDENTITY_BASE=http://127.0.0.1:9898 TENANT=mytenant SERVICE=myapp EXCHANGE_SECRET=… \
    php -S localhost:9292 examples/handoff_test/index.php
  ```

## solis-token: an API key in, a Bearer token out

Bearer-only endpoints (`bearer_only`) never take an API key: a raw
`Authorization: ApiKey …` gets a 401 that names identity's token route. A
script or a `curl` call first trades its key there for a short-lived Bearer
token for that one application, then sends `Authorization: Bearer <token>`.
`solis-token` does that trade and prints the token.

- **The key** comes from `SOLIS_API_KEY` or `--key-file <path>`, never from the
  command line, where it would end up in the shell history and the process list.
- **Where to trade it**, one of:
  - `--endpoint <url>`: the endpoint you want to call. It is asked once with
    no credential; its 401 names the token URL (`token_url`).
  - `--token-url <url>`: the token URL itself
    (`<identity>/<workspace>/<application>/auth/token`).
  - `--identity <url> --tenant <workspace> --application <slug>`: the same, in parts.
- **Output**: the token, or with `--header` the whole `Authorization: Bearer …`
  line, ready for `curl -H`.
- **Exit codes**: 0 printed a token, 1 identity gave none (wrong key, no
  access), 2 a usage error.

```bash
export SOLIS_API_KEY=…          # or: --key-file ~/.config/solis/key
curl -H "$(bin/solis-token --endpoint https://data.example.org/libis/todo/items --header)" \
  https://data.example.org/libis/todo/items
```

The token lasts minutes. A long script asks again, or uses the library's
BearerClient, which keeps the token and fetches a new one on a 401.

## Contract (mirrors the Ruby middleware)

- Cookie name: `solis_session`
- JWKS: `<identityBase><mountpoint>/.well-known/jwks.json` — the mountpoint is
  optional and empty by default (identity at the root of its own host); set it
  only where solis-identity is mounted under a path
- Guest role: `app_guest_roles[service_name]` in
  `<identityBase><mountpoint>/.well-known/openid-configuration` (fail-open to
  no-guest when identity is unreachable)
- Own tokens (`token_exchange`): `POST <identityBase><mountpoint>/<tenant>/<service_name>/auth/token`
  with the session cookie or `Authorization: ApiKey`
- Signature: RS256 only; `exp`/`nbf`/`iat` enforced with 60 s leeway
- Audience: with `service_name` set, `aud` must contain it (array or string form);
  otherwise the request is treated as having no session. Without `service_name`,
  `aud` is not checked — set it in every service
- Key rotation: an unknown `kid` triggers one forced JWKS refresh before failing — at most once
  per 60 seconds, failed attempts included, so tokens with made-up kids cannot turn every request
  into a JWKS request to solis-identity (the same rule as the Ruby solis-session). The stamp is
  kept in the JWKS cache file, so **set `cache_dir`**: under PHP-FPM each request builds a new
  `Session`, and without a cache file the limit only holds within one request

## Testing

```bash
composer install
composer test
```

The fixtures in `tests/fixtures/` mirror the **exact** JWKS shape and RS256
signing solis-identity's `JwtIssuer` emits — same header key order, same JWK
member order, same unpadded base64url — so a green suite exercises the verifier
against the wire format it meets in production. The claims are fictional and
the signing keys are generated and discarded per run; only public halves are
committed. Regenerate:

```bash
php tests/fixtures/generate.php
```

Regenerating produces new RSA keys, so `jwks.json` and all three tokens change
together — commit them as a set.

Runs clean on PHP 8.2:

```
OK (178 tests, 360 assertions)
```

No PHP on hand? The suite runs in a container with nothing else installed:

```bash
docker build -t solis-session-php . && docker run --rm solis-session-php
```

**Sessions that end early.** Someone who signs out, or whose account is disabled or gets a new password,
still holds tokens that have not expired. solis-identity lists those sessions next to its keys
(`/.well-known/withdrawn-sessions.json`); the library reads the list every 30 seconds and refuses their
tokens. It needs no setting, but set `cache_dir`: without it every request reads the list. When the list cannot be read, the last one stays in use, with a warning.

## License

MIT — see [LICENSE](LICENSE).
