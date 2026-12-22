# handoff_test

A throwaway app for testing solis-identity's code handoff
(`/:tenant/:application/auth/exchange`) and Bearer access through
`solis-session-php`. The PHP counterpart of the gem's
`examples/ruby/handoff_test`: same routes, same environment variables.

## On solis-identity

On the application (`/applications/<SERVICE>/edit`):

1. **Token format:** `bearer`. Identity only adds a `_code` to the
   return URL for bearer apps.
2. **Home URL** or **redirect whitelist:** `http://localhost:9292/`.
   Identity sends a code only to an address the app registered.
3. **Exchange client secret:** generate one and put it in
   `EXCHANGE_SECRET`.
4. The account you sign in with needs a role on the app, or the app needs a
   default role.

## Run

    IDENTITY_BASE=http://localhost:4567/_ TENANT=mytenant SERVICE=myapp \
    EXCHANGE_SECRET=abc123 php -S localhost:9292 examples/handoff_test/index.php

Run identity and this app on different ports (or hosts) so their cookies
don't overlap. This app stores its token in `<SERVICE>_session`.

## Test

Browser: open http://localhost:9292/ and follow these steps:
identity login → `?_code=…&_counter=1` → exchange → clean URL → JSON.

Bearer (`/token` needs no sign-in: the API key is the credential):

    TOKEN=$(curl -s -H "X-Api-Key: <raw-key>" http://localhost:9292/token | jq -r .access_token)
    curl -H "Authorization: Bearer $TOKEN" http://localhost:9292/me

Without a token, a JSON client gets a 401:

    curl -i -H "Accept: application/json" http://localhost:9292/me

Debugging: `SOLIS_SESSION_DEBUG=1` logs why a request was rejected.
In identity's log, `invalid_client` means the secret is wrong and
`invalid_code` means the code was already used or has expired.
