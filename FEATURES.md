# solis-session-php: conformance with solis-session

The root list is [`solis-session/FEATURES.md`](../solis-session/FEATURES.md)
(the Ruby gem is the reference). Every ID there has a row here.

Statuses: `✅` same behaviour · `≈` adapted to PHP, same contract · `⚠` deliberately
different (see the note) · `✗` missing · `n/a` does not apply.

PHP has no request pipeline to sit in, so the middleware is `Session::handle()` /
`Session::protect()` called at the top of a front controller, and the Rack env is
replaced by methods on `Session` and `Claims`. Without `cache_dir` every cache
(JWKS, tokens, guest role, lobby health) lives for one request only.

Checked against solis-session 1.1.2 on 2026-12-21.

## TOK — Token verification

| ID | Status | Where | Note |
|----|--------|-------|------|
| TOK-01 | ✅ | `Jwt::verify` | |
| TOK-02 | ✅ | `Jwks` | `jwks_ttl`; kept on disk with `cache_dir` |
| TOK-03 | ✅ | `Jwks::publicKeyFor` | `JwksRefetchTest` |
| TOK-04 | ✅ | `Jwt::verify($audience)` | `AudienceTest` |
| TOK-05 | ⚠ | `Jwt::verify` | 60 s leeway by default (`leeway` option); Ruby has none |
| TOK-06 | ✅ | `Session::verify` | `JwksUnavailableException` always logged |
| TOK-07 | ≈ | `Session::verify` | `debug` option or `SOLIS_SESSION_DEBUG` logs the rejection message |
| TOK-08 | ⚠ | `Session::logUnauthenticated` | Only aud / iss / exp of the unverified token are logged, never the token |
| TOK-09 | ✅ | `WithdrawnSessions` | Without `cache_dir` the list is read on every PHP-FPM request |

## REQ — Per-request authentication

| ID | Status | Where | Note |
|----|--------|-------|------|
| REQ-01 | ✅ | `Session::extractToken` | |
| REQ-02 | ⚠ | `skip_paths` | Default is empty: the front controller decides what it protects |
| REQ-03 | ≈ | `Session`, `Claims` | `claims()`, `tenant()`, `Claims::tenantName()/roles()/appRoles()/branding()`, `navbarUrl()`, `tokenUrl()`, `loginUrl()`, `logoutUrl()` |
| REQ-04 | ≈ | `Session::policy()` | Policy settings are options of `Session`, not request values |
| REQ-05 | ✅ | `Session::loginResponse` | |
| REQ-06 | ✅ | `Session::loginRedirect`, `loginUrl()` | Default login `<identity>/<tenant>[/<service>]/login` (no `login_url` default) |
| REQ-07 | ✅ | `Session::loginRedirect` | Service name HTML-escaped |
| REQ-08 | ✅ | `Session::navbarUrl` | |
| REQ-09 | ✅ | `Session::tokenUrl` | |
| REQ-10 | ≈ | `Session::withRolesHere` | The claims object itself holds no roles of another workspace: applications read them from it |
| REQ-10 | ≈ | `new Session($identityBase, ['mountpoint'])` | Takes the identity base and derives the JWKS URL, the other way round |
| REQ-11 | ⚠ | `Session::logUnauthenticated` | One line, no headers, no raw token (see TOK-08) |

## GST — Guests

| ID | Status | Where | Note |
|----|--------|-------|------|
| GST-01 | ✅ | `Session::guestAppRole`, `isGuest()`, `appRoles()` | |
| GST-02 | ✅ | `default_app_role` | Absent or null: no guests |
| GST-03 | ⚠ | `Session::guestRole()` | Looked up only with `default_app_role => true` (kept 5 min with `cache_dir`), so an absent option never costs a request to identity |

## HND — Cross-domain one-time-code handoff

| ID | Status | Where | Note |
|----|--------|-------|------|
| HND-01 | ✅ | `code_handoff`, `exchange_url` | |
| HND-02 | ≈ | `Session::redeem` | From `login_url` when given, else `<identity>/<tenant>/<service>/auth/exchange` |
| HND-03 | ✅ | `Session::redeem` | Also refuses a code that is not header-safe |
| HND-04 | ✅ | `Session::exchangeCode` | |
| HND-05 | ✅ | `Session::redeem` | |
| HND-06 | ✅ | `Session::buildCookie` | |

## APP — Signing in at the application itself

| ID | Status | Where | Note |
|----|--------|-------|------|
| APP-01 | ✅ | `configure()` | `InvalidArgumentException` without service and tenant |
| APP-02 | ✅ | `loginBase`, `redeem` | |
| APP-03 | ✅ | `authenticate()` | |
| APP-04 | ✅ | `handle()` | `SessionHandleTest` |
| APP-05 | ✅ | `handle()` | |
| APP-06 | ✅ | `nextUrl()` | |
| APP-07 | ✅ | `handle()` | |
| APP-08 | ✅ | `publicBase()`, `appCookiePath()` | Also falls back to the script's folder |
| APP-09 | ✅ | `signInUrl()`, `signOutUrl()` | |

## XCH — Tokens of its own

| ID | Status | Where | Note |
|----|--------|-------|------|
| XCH-01 | ✅ | `TokenExchange::forApiKey` | |
| XCH-02 | ✅ | `TokenExchange::forget/clear` | Across requests with `cache_dir` |
| XCH-03 | ✅ | `Session::bearerTokenFor` | |
| XCH-04 | ✅ | `Session::exchangedPayload`, `TokenExchange::forSession` | `TokenExchangeTest` |
| XCH-05 | ✅ | `TokenExchange` | `MAX_ENTRIES` 10 000 |
| XCH-06 | ✅ | `Session::exchangedPayload` | |
| XCH-07 | ✅ | `Session::exchangedPayload` | |

## ACC — Signed in, no access here

| ID | Status | Where | Note |
|----|--------|-------|------|
| ACC-01 | ✅ | `AccessState::MESSAGES` | `AccessStateTest` |
| ACC-02 | ✅ | `AccessState::forSession` | |
| ACC-03 | ✅ | `AccessState::forToken` | |
| ACC-04 | ✅ | `AccessState::requestAccessUrl` | |
| ACC-05 | ✅ | `AccessState::json/html`, `Session::accessResponse` | |
| ACC-06 | ✅ | `handle()` | |
| ACC-07 | ✅ | `launcherUrl()` | From `identity_public_url` when set |

## LAN — Endpoint lanes

| ID | Status | Where | Note |
|----|--------|-------|------|
| LAN-01 | ✅ | `anonymous`, `isAnonymous()` | |
| LAN-02 | ✅ | `refusedCredential()` | |
| LAN-03 | ✅ | `bearer_only` | |
| LAN-04 | ✅ | `refusedApiKey()` | |
| LAN-05 | ✅ | `publicTokenUrl()` | |

## LOB — solis-lobby gate

| ID | Status | Where | Note |
|----|--------|-------|------|
| LOB-01 | ✅ | `LobbyGate::build` | |
| LOB-02 | ✅ | `LobbyGate::bypass/navigation` | |
| LOB-03 | ✅ | `LobbyGate::cleared` | Also requires `exp` on the pass |
| LOB-04 | ✅ | `LobbyGate::toLobby` | |
| LOB-05 | ✅ | `LobbyGate::responseFor` | |
| LOB-06 | ✅ | `LobbyGate::responseFor` | Unreachable keys also remembered for `health_ttl` |
| LOB-07 | ✅ | `LobbyGate::reachable` | |
| LOB-08 | ✅ | `LobbyGate::enabled` | |
| LOB-09 | ✅ | `LobbyGate::warn` | |

## POL — Policy

| ID | Status | Where | Note |
|----|--------|-------|------|
| POL-01 | ✅ | `PolicyClient` | |
| POL-02 | ✅ | `PolicyClient::buildInput` | Same key set; `PolicyClientTest` |
| POL-03 | ✅ | `PolicyClient::guestInput` | |
| POL-04 | ✅ | `PolicyClient::principals` | |
| POL-05 | ✅ | `PolicyClient::memberHere` | |
| POL-06 | ✅ | `PolicyClient::effectiveRoles` | |
| POL-07 | n/a | | PHP array keys are already strings |
| POL-08 | ✅ | `PolicyClient` | |
| POL-09 | ✅ | `Decision` | |
| POL-10 | ✅ | `Filters` | |
| POL-11 | ✅ | `PolicyClient` | |
| POL-12 | ✅ | `Session::policyDecision`, `authorize()` | |

## HLP — Request helpers

| ID | Status | Where | Note |
|----|--------|-------|------|
| HLP-01 | ≈ | `claims()`, `tenant()`, `Claims` | |
| HLP-02 | ≈ | `isAuthenticated()`, `isGuest()`, `Claims::hasRole()`, `hasAppRole()` | |
| HLP-03 | ✅ | `requireRole()`, `requireAppRole()` | |
| HLP-04 | ✅ | `requireLogin()` | |
| HLP-05 | ✅ | `logout()` | Also clears the app cookie |
| HLP-06 | ✅ | `Claims::groups()`, `apiKeysEnabled()` | Also `feePaid()`, `tenants()` |
| HLP-07 | ✅ | `access()`, `hasNoAccess()`, `denyAccess()` | |
| HLP-08 | ≈ | `Session::navbar()` | Fetched server-side and printed in the page; no proxy route or HTMX |

## FWD — Forwarded base URL

| ID | Status | Where | Note |
|----|--------|-------|------|
| FWD-01 | ✅ | `ForwardedBaseUrl::baseUrl` | `ForwardedBaseUrlTest` |
| FWD-02 | ✅ | `ForwardedBaseUrl` | |
| FWD-03 | ≈ | `ForwardedBaseUrl::prefix/join` | A helper: sets nothing on the request |

## IDC — Identity API clients

| ID | Status | Where | Note |
|----|--------|-------|------|
| IDC-01 | ✅ | `KvClient` | |
| IDC-02 | ≈ | `AttributesClient` | `forClaims(Claims)` instead of `for_session(env)` |
| IDC-03 | ✅ | `UsersClient` | `list(['tenant'=>…])` |
| IDC-04 | ✅ | `InvitationsClient`, `InvitationsException::reason()` | |

## CLI — Scripts

| ID | Status | Where | Note |
|----|--------|-------|------|
| CLI-01 | ✅ | `BearerClient::discover` | |
| CLI-02 | ✅ | `BearerClient` | |
| CLI-03 | ✅ | `TokenCommand`, `bin/solis-token` | |

## EXM — Examples

| ID | Status | Where | Note |
|----|--------|-------|------|
| EXM-01 | ✅ | `examples/api` | `php -S 127.0.0.1:8083`. `/me` falls back to the token's workspace, since `Session::tenant()` is only the configured one. Test: `ExamplesTest::testApiLanes` |
| EXM-02 | ✅ | `examples/whoami` | `127.0.0.1:8084`; navbar rendered server-side. Test: `ExamplesTest::testWhoAmI` |
| EXM-03 | ✅ | `examples/policy` | `127.0.0.1:8088`. Test: `ExamplesTest::testPolicy` (needs `SOLIS_TEST_OPA_URL`), `testPolicyFailsClosed` |
| EXM-04 | ✅ | `examples/handoff_test` | `localhost:9292`. Same routes and environment variables as the gem's; `/token` needs no sign-in. Test: `ExamplesTest::testHandoffBrowser`, `testHandoffBearer` |
| EXM-05 | ✅ | README, *solis-token: an API key in, a Bearer token out* | |

Not numbered: `examples/docker` (check page against a running identity, no
Composer), `examples/wordpress` (single sign-on must-use plugin),
`examples/igelu` (two applications against identity.igelu.org).
