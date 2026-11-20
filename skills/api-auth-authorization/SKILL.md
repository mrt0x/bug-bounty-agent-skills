---
name: api-auth-authorization
description: >-
  Test API authentication and authorization — the OWASP API Top 10 access-
  control core. Covers BOLA / object-level authorization (API1 — swap object ids
  across accounts and tenants, incl. GraphQL GIDs), broken authentication (API2
  — missing/weak API auth, API keys in URLs/bundles, token scoping, OAuth
  client-credentials scope escalation), function-level authorization / BFLA
  (API5 — low-priv access to admin methods via method, path, or GraphQL
  mutation), mass assignment (binding privileged fields like
  role/isAdmin/tenantId), sensitive business flows (API6), and server-side
  parameter pollution into an internal API path. Use when a target exposes a
  REST/GraphQL/gRPC API with object ids, user/tenant scoping, admin functions,
  API keys/tokens, or object-update endpoints. Endpoint discovery, excessive
  data, rate limiting, and protocol mechanics are owned by `api-discovery-
  testing`; JWT crypto forgery and OAuth flow attacks by `web-auth-access-
  control`. Uses the two-account method in `methodology`.
---

# API Authentication & Authorization

BOLA and BFLA are the two most-exploited API bug classes — and the same root cause
in REST, GraphQL, and gRPC: the server trusts an identifier or route the client
controls without checking the caller owns it or may call it. Run `methodology`
first; its **two-account / two-tenant diffing method** is the engine for everything
here (A = attacker, B = victim; proof = A's credential reaching B's object or an
admin-only function).

> These are the same class as web IDOR/privilege-escalation, framed for APIs
> (token auth, JSON/GID object ids, per-method authz). `web-auth-access-control`
> owns the browser-session web app; this skill owns the API.

---

## 1. BOLA — Broken Object Level Authorization (API1)

The #1 API bug. Any endpoint that takes an object identifier is a candidate.

```
# swap the id across two accounts / two tenants
GET  /api/v2/users/{id}          /orders/{id}        /invoices/{id}/download
PUT/DELETE /api/items/{id}                            # write/delete another's object
GET  /api/items?owner_id=OTHER   ?account_id=OTHER    # list-scope / filter leak
# identifiers hide in many places — test each:
#   path, query, JSON body, custom header (X-Tenant-ID, X-Account-Id), cookie,
#   GraphQL node(id:"gid://.../Invoice/<other>"), relay global IDs (base64 type:id)
# nested-object BOLA: expand a relation the parent authz didn't re-check
#   GraphQL: { order(id:MINE){ customer{ paymentMethods{ card } } } }
#   OData:   /Orders?$expand=Customer($expand=PaymentMethods)
```
UUIDs don't make it safe if they leak (in other responses, logs, referrers).
Predictable/sequential ids are trivially enumerable. **Proof** = account A reading
or changing account B's object — a 200 returning *your own* data is not BOLA.
Severity: read PII = Medium–High, cross-tenant or write/delete = High–Critical.

## 2. Broken authentication (API2)

```
Missing auth: drop the Authorization header / API key entirely → compare status.
  (Mind the layer-ordering trap in methodology: a validation 400 ≠ auth passed.)
Gateway-only auth: hit the service origin directly, bypassing the API gateway ACL.
API keys in the wrong place: in the URL/query (logged, cached, in Referer), in JS
  bundles, in mobile APKs, in git — then replay them.
Token scoping: a read-scoped token accepted on a write endpoint; a token for
  tenant/app A accepted by tenant/app B (missing aud/app_id check — "pass-the-token").
OAuth client-credentials scope escalation:
  curl -X POST /oauth/token -d 'grant_type=client_credentials&client_id=X&client_secret=Y&scope=admin'
Session/token not invalidated after logout/rotation; refresh-token replay.
```
JWT *crypto* forgery (alg:none, RS256→HS256, kid/jku/jwk) and OAuth *flow* attacks
(redirect_uri/state/PKCE) are owned by `web-auth-access-control` — apply them to
API bearer tokens; the API-specific angle (token placement, scope, audience) is here.

## 3. BFLA — Broken Function Level Authorization (API5)

A low-privilege (or unauthenticated) caller reaches a higher-privilege function.

```
Admin function as a normal user:  POST /api/admin/users        GET /api/admin/export
Guess the admin verb/path from the spec or by pattern (…/users/{id} → …/admin/users/{id})
Method-based BFLA: endpoint allows GET to a normal user but PUT/DELETE is unguarded
GraphQL: call an admin/unscoped mutation as a low-priv user
  mutation { createAdminUser(input:{role:ADMIN,...}){ token } }    # AS Watson pattern
  mutation { runnerUpdate(input:{id:MINE, associatedProjects:[VICTIM]}) }  # GitLab CVE-2023-2478
gRPC: invoke an internal/admin method directly when metadata/auth isn't enforced
```
Test every function in the spec as A (low-priv) and unauthenticated. Proof = the
privileged function executes for a caller who shouldn't be able to call it.

## 4. Mass assignment (privilege via extra fields)

Object-update endpoints bind the whole request body to the model, so the client can
set fields it shouldn't:
```
PATCH /api/users/me        {"role":"admin"}  {"is_admin":true}  {"verified":true}
                           {"emailVerified":true}  {"tenant_id":"<other>"}  {"balance":99999}
Signup/profile/reset endpoints are prime; the spec's write DTO
  (components.schemas.UserUpdateDto) enumerates the exact field names to try.
GraphQL mutations are mass-assignment magnets — send extra input-object fields.
```
Prove the field *persisted and took effect* (re-read the object; reach the
privileged capability), not just a 200. Mass-assigning `role:admin` on signup →
instant ATO.

## 5. Unrestricted sensitive business flows (API6)

An API exposes a business flow (ticket purchase, invite, reward claim, transfer)
without the anti-automation the UI implies, letting one actor exhaust/abuse it.
Overlaps business logic — the *authorization/anti-automation gap* is here, the
*financial logic* is `web-business-logic`.

## 6. Server-side parameter pollution → internal API

When a frontend endpoint interpolates your input into an *internal* API URL path/
query (password reset, account lookup, profile fetch):
```
username=administrator%23                      # # truncates the rest of the backend URL
username=administrator%2f..%2fvictimuser       # traverse to another object
username=admin/field/passwordResetToken%23     # append a route segment, read a secret field
```
Distinct errors (`Invalid route`, `API definition`, `unsupported field`) mean your
value is being routed server-side. Strongest proof: read another user's reset token/
secret, then complete ATO through the normal flow.

---

## Validation gates

| Class | Proof |
|---|---|
| BOLA | account A reads/changes account B's object (show both identities) |
| broken auth | request succeeds with no/invalid/underscoped/wrong-audience credential |
| BFLA | a privileged function executes for a low-priv/unauth caller |
| mass assignment | the privileged field persisted and granted the capability |
| SSPP | another user's secret/token read via the internal route |

## Remediation (concise)

Check object ownership on every access (`obj.owner == caller`), not just that the
caller is authenticated; derive the tenant/user from the session, never from a
client-supplied id/header; enforce function authz server-side per endpoint and per
GraphQL field/mutation (deny by default); split read vs write DTOs so privileged
fields can't be bound; validate token scope and audience on every call; rate-limit
sensitive flows.

## Handoffs

- Endpoint discovery, excessive data, rate limiting, protocol mechanics →
  `api-discovery-testing`.
- JWT crypto forgery, OAuth/OIDC flow attacks, SAML → `web-auth-access-control`.
- The financial impact of an abused flow → `web-business-logic`.
- Two-account method, layer-ordering trap → `methodology`. Write-up → `reporting`.
