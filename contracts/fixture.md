# Loopback authorization fixture boundary

One preconfigured public client, `fixture-public`. The only callback is
`http://127.0.0.1:<current-port>/callback`. The local operator is trusted and
must keep the workspace private (mode 0700) and synthetic. The only login
identities are reader and editor, with bootstrap passwords read once from stdin
and stored only as salted bcrypt hashes. There is no listener on an external
interface; exact Host and optional Origin checks apply. Plain HTTP is allowed
only in this limited loopback tool. Do not treat this as security guidance for
public deployment.

HTTP form input has a 4096-byte cap and rejects unknown or duplicate parameters,
transfer encodings, and URL token transport. Missing, expired or replayed
credentials fail without a token. All responses are no-store; OAuthLib debug
and request logs are disabled. Real-time clock is used unless the trusted
operator explicitly supplies a fixed Unix clock for tests. No route exposes
clock control to a client.

## Endpoints

| Route | Contract |
| --- | --- |
| POST /authorize | Fixture resource owner uses HTTP Basic, first-party synthetic credentials only. Requires `X-Fixture-Consent: yes` as explicit lab consent, exact `client_id`, `redirect_uri`, `response_type=code`, nonempty `scope`, bounded `state`, and `code_challenge` with its required method `S256`. |
| GET /callback | Local no-content landing point for state and code. The client must check correspondence to its own transaction; tests do that before exchange. |
| POST /token | Code grant requires exact callback, `client_id`, one-time `code`, and valid `code_verifier`; refresh requires client ID and live refresh token. Optional refresh scope can narrow but not widen the grant. |
| POST /revoke | Requires client ID and opaque token; optional token type hint. A known active token revokes its local pair and session family; unknown or previously revoked values are idempotent. |
| GET /resource | Bearer accepted only from the Authorization header. Requires `read` scope and a currently permitted subject. |
| POST /resource | Bearer with `write` scope and a current editor role increments a fixture counter. |

Reader requests cannot mint write scope. Editor can authorize either scope.
Native admission is re-evaluated against the current stored role before
issuance, rotation, revocation, and resource effects. Credentials, state,
and token strings do not enter the native policy runner.

Codes expire after 120 seconds. Access expiry is capped at 180 seconds.
The absolute fixture session deadline is 30 minutes; it does not extend on
rotation. A successful refresh consumes the old refresh token and invalidates
its paired access token. Replaying a spent token is rejected without minting
or mutating credentials; incident response such as automated replay-triggered
family revocation is not exercised. Clients can explicitly revoke a live
pair. This is not a claim of satisfying a production OAuth security BCP.

## Records

Only random credential digests are persisted for authorization codes, refresh
tokens, and access tokens. The code also keeps the S256 challenge, exact
redirect and granted role-derived scopes until local fixture disposal.
Opaque token generation and verifier comparison are supplied by OAuthLib;
there is no application signing/encryption algorithm. The virtual protected
resource contains only a counter.

Each committed change of code, credentials or counter records a fixed audit
event code and role in the same SQLite transaction. If audit persistence fails,
the transaction rolls back and its successful response is not released.
Denied checks do not commit credential state or a counter change. These are
durable fixture receipts, not signed audit logs. DELETE, audit exports, retention
management and incident operations are not presented as production-ready.

## Recovery and rotation

Use a fresh private workspace to re-bootstrap this disposable fixture. It does
not copy account passwords, tokens, or stored sessions from another project.
Stop the old lab before rolling to a fresh workspace. For active session
revocation use the local revoke endpoint; for loss of the disposable database,
start with a new workspace and different synthetic passwords. No external
directory, identity recovery channel, key manager, or live SMS is integrated.
