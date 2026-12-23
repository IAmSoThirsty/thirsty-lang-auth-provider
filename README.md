# Thirsty-Lang Auth Provider

A Linux loopback identity and authorization fixture. It uses OAuthLib 4.0.1
for OAuth authorization code, S256 PKCE, bearer validation, refresh, and
revocation. Thirsty-Lang 0.9.25 makes the consent, role, resource permission,
and credential-lifecycle decisions at runtime. SQLite stores the local
session state and transaction receipts. bcrypt handles password hashing
and verification using synthetic fixture accounts.

**Do not expose this service or use real credentials.** It binds only to
127.0.0.1 on plain HTTP and uses a local resource-owner credential challenge
for the fixture. No browser login UI, external identity provider, shared
deployment, or live data is supported.

## Run it

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
python tests/verify.py
```

The test entry point bootstraps ephemeral local accounts, starts the actual CLI
server, performs the PKCE callback and token exchange, and verifies
authorization, rotation, expiry, revocation, replay rejection and rollback.

To start a standalone synthetic workspace, provide two different fixture
passwords through standard input. The command below is an example with made-up
passwords, not a deployment or a credential-management procedure.

```sh
mkdir -m 700 auth-fixture
printf '%s\n' '{"reader":"sample-fixture-reader","editor":"sample-fixture-editor"}' \
  | tl-auth init --workspace auth-fixture
tl-auth serve --workspace auth-fixture
```

The command reports its loopback origin and exact callback. See
[the endpoint and evidence contract](contracts/fixture.md) for HTTP fields,
permissions and proof limits. `tl-auth contract` prints its HAP-1 registration.

## References and limits

- [OAuthLib request validator](https://oauthlib.readthedocs.io/en/latest/oauth2/validator.html)
  and [OAuthLib refresh grant](https://oauthlib.readthedocs.io/en/latest/oauth2/grants/refresh.html)
- [RFC 7636, PKCE](https://www.rfc-editor.org/rfc/rfc7636) and
  [RFC 7009, OAuth 2 token revocation](https://www.rfc-editor.org/rfc/rfc7009)

These tests exercise a narrow local profile, not a certification or full
OAuth/OIDC implementation. OIDC, JWT/JWK, SAML, MFA, social sign-in, and
client-credentials grants remain unimplemented in the feature ledger.
MIT; dependencies keep their own licenses.
