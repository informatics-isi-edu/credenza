# ADR-0002: Optional Consent UI with Delegation Transparency

## 1. Status

**Accepted**
Decision Date: 2026-03-12

### Review History

| Date       | Status   | Notes                                                                                  |
|------------|----------|----------------------------------------------------------------------------------------|
| 2026-03-12 | Proposed | Initial draft covering authorization and delegation consent design                     |
| 2026-03-31 | Accepted | Implementation complete; architecture section updated to reflect actual implementation |
| 2026-12-07 | Proposed | Addendum A (section 10): per-client claim requirements, checked before consent          |
| 2026-12-07 | Proposed | Addendum A implemented on `ras_compat`; section 10 updated to match                    |

---

## 2. Context

ADR-0001 explicitly states that Credenza SHALL NOT implement a consent UI,
deferring authorization policy entirely to upstream IDPs and admin-time
client registry configuration. This was appropriate for the initial narrow
OAuth AS scope, where all clients are first-party or internally administered.

Two developments motivate revisiting this decision:

### 2.1 External and Semi-Trusted Clients

As Credenza gains adoption as an OAuth AS, the client population may expand
beyond fully first-party integrations. Even in controlled deployments, there
is a distinction between:

- **First-party clients**: Internal tools built and operated by the same
  organization. Admin registration implies full trust. No runtime consent
  needed.
- **Semi-trusted clients**: External or third-party tools that authenticate
  via Credenza but are not operated by the same team. Admin registration
  permits them to exist; runtime consent informs the user of what they are
  authorizing.

### 2.2 Delegation Transparency

The more significant driver is delegation via token exchange (RFC 8693).

In the MCP deployment model:

1. A user authorizes an MCP client to access the MCP RS.
2. The MCP RS later exchanges the user's token for a derived token scoped
   to a downstream service (e.g., DERIVA catalog APIs).
3. The MCP RS calls that downstream service as the user, without any
   further user interaction.

Under the current model, the user has no visibility into step 2 or 3. They
authorized the MCP client to access the MCP RS; they did not explicitly
authorize the MCP RS to impersonate them downstream.

This is not a security flaw -- the token exchange policy is enforced via
`allowed_token_exchange_targets`, which is admin-controlled and default-deny.
The user cannot be impersonated by any service not explicitly permitted in
the registry. However, it is an **informed consent gap**: the user does not
know, at authorization time, that their identity will be delegated further.

Standard OAuth scope consent ("this app wants to read your email") does not
cover this. Scopes describe what the client can access; they do not describe
downstream delegation chains. These are genuinely different consent surfaces.

### 2.3 Relationship to ADR-0001

This ADR does not replace ADR-0001. It partially revises the "no consent UI"
position in a targeted way:

- The general principle (no rich authorization policy UI, no role engines,
  no dynamic scope negotiation) is preserved.
- A narrow, optional consent mechanism is introduced for delegation
  transparency and external client authorization.
- First-party internal clients continue to operate without any consent UI.

---

## 3. Decision

Credenza SHALL introduce an optional, policy-driven consent mechanism
controlled entirely by client registry configuration.

### 3.1 Two Consent Surfaces

Two distinct consent surfaces are defined, presented together in a single
consent page when applicable:

**Authorization consent** -- the user approves the client's request to
access a resource server on their behalf. Analogous to standard OAuth
consent but limited to what is already policy-bounded in the registry
(no free-form scope grant negotiation).

**Delegation consent** -- the user is informed that the resource server
they are authorizing can impersonate them downstream, via token exchange,
when accessing other services. This is surfaced by Credenza automatically
based on the RS's `allowed_token_exchange_targets` configuration.

Delegation consent is the primary motivation for this ADR. Authorization
consent is a natural companion and covers the semi-trusted client case.

### 3.2 Consent Is Opt-In Per Client

Consent is gated by a `require_consent` field on `ClientRecord`:

- `require_consent: false` (default for internal clients) -- no consent
  page is shown; the flow proceeds as it does today.
- `require_consent: true` -- a consent page is presented before the
  authorization code is issued. Applies to both authorization and
  delegation surfaces.

First-party clients SHALL continue to set `require_consent: false`.
No behavior change occurs for any existing client registration.

### 3.3 Consent Is Stored Per User Per RS

Granted consent is stored and reused within a configurable TTL (default:
90 days) to avoid re-prompting on every login.

Consent is keyed by `(sub, rs_resource_uri)` rather than
`(sub, client_id)` for delegation consent, because the delegation
capability belongs to the RS, not the client. A user who grants
delegation consent for a given RS does not need to re-grant it when
a different client later requests a token for the same RS.

Authorization consent (client-level) is keyed by `(sub, client_id)`.

Both keys are checked at consent evaluation time. The consent page is
only shown if either key is missing or stale.

### 3.4 Consent Covers Maximum Permitted Delegation, Not Actual Use

The delegation consent page shows the full set of downstream services
the RS is permitted to reach via token exchange (`allowed_token_exchange_targets`).
It does not attempt to infer which downstream services will actually be
called for a given user session. This is consistent with how standard OAuth
scope consent works -- users consent to the maximum permitted capability.

### 3.5 Consent Does Not Expand Permissions

The consent UI is informational and confirmatory. It does not allow users
to grant permissions beyond what the admin has configured. A user cannot
consent to exchange targets that are not in `allowed_token_exchange_targets`.
A user cannot consent to scopes not in `allowed_scopes`. Deny is an option;
custom grant is not.

---

## 4. Architecture

### 4.1 Insertion Point

Consent is evaluated in `login.py`'s `callback()`, after the user has
been authenticated by the upstream IDP and userinfo is available, but
before the authorization code is issued.

The existing code path:

```
IDP authenticates user
  -> callback()
  -> [oauth flow?] -> issue auth code -> redirect to client
```

With consent inserted:

```
IDP authenticates user
  -> callback()
  -> [oauth flow?]
       -> [require_consent?] --(no)--> issue auth code -> redirect to client
                |
               yes
                -> [consent already on record?] --(yes, covers request)--> issue auth code -> redirect to client
                                |
                               no
                                -> store pending state
                                -> redirect browser to GET /authorize/consent
                                        |
                                   render consent page
                                        |
                                   POST /authorize/consent
                                        |
                            +-----------+-----------+
                           deny                  approve
                            |                       |
                    redirect to client        store consent record
                    error=access_denied       issue auth code
                                              redirect to client
```

### 4.2 Pending Consent State

Because consent interrupts an in-progress callback, all authentication
results must be persisted temporarily while the user interacts with the
consent page. A `pending_consent` key type is introduced in the session
store, distinct from authorization codes and session records.

Pending consent records:
- Are keyed by a random token (`token_hex(16)`) passed as a query parameter
- Have a short TTL (default: 5 minutes)
- Are atomically consumed (read-and-delete) when the consent form is submitted
- Contain: `sub`, `userinfo`, `session_id`, `authn_request_ctx`, upstream tokens

Upstream tokens in the pending record are subject to the same TTL and
should not be stored beyond what is necessary to complete the auth code
issuance at consent completion.

### 4.3 Delegation Target Lookup

To display delegation targets, Credenza must determine which RS is
being authorized (from the `resource` parameter in `/authorize`) and
look up that RS's `allowed_token_exchange_targets`.

This requires a reverse index on the client registry: given a resource
URI, find the client record that controls that resource. `ClientRegistry`
SHALL maintain an inverted index built at load time:

```python
def find_rs_by_resource(self, resource_uri: str) -> ClientRecord | None:
    ...  # O(1) lookup via pre-built index
```

An RS whose `allowed_token_exchange_targets` is empty or absent has no
delegation capability to disclose. No delegation consent panel is shown
for such RS registrations.

### 4.4 New ClientRecord Fields

```python
require_consent: bool = False
consent_display_name: str = ""        # human-readable name shown on consent page
consent_labels: dict[str, str] = {}  # per-client label overrides for scopes/resources
```

### 4.5 Consent Label Resolution

Human-readable labels for scopes and resource URIs are resolved via a three-layer merge:

1. **Global** -- `consent_labels.json` (path configured by `CONSENT_LABELS_FILE`); covers
   standard OIDC scopes (`openid`, `email`, `profile`, `offline_access`) and
   commonly-used DERIVA resource URIs.
2. **Realm** -- `consent_labels` dict in the relevant IDP profile entry in
   `oidc_idp_profiles.json`; covers IDP-specific scopes (e.g. Globus URN scopes).
3. **Per-client** -- `consent_labels` on the `ClientRecord`; highest priority,
   used to override generic labels with client-specific phrasing.

Merge order: global <- realm <- per-client (later layers override earlier).

### 4.6 New Session Store Operations

```python
# Pending consent -- bridges callback to consent page (5-minute TTL)
store.set_pending_consent(key: str, data: dict, ttl: int)
store.get_pending_consent(key: str) -> dict | None           # peek (non-consuming)
store.get_and_consume_pending_consent(key: str) -> dict | None  # atomic consume

# Two separate granted consent record surfaces
store.set_consent_auth(principal: str, client_id: str, ttl: int)
store.get_consent_auth(principal: str, client_id: str) -> dict | None

store.set_consent_deleg(principal: str, rs_resource: str, ttl: int)
store.get_consent_deleg(principal: str, rs_resource: str) -> dict | None
```

Consent records are keyed by `iss/sub` principal composite (not bare `sub`) to
prevent cross-issuer collisions when multiple IDPs are configured. Store keys
are SHA-256 hashed to safely accommodate URIs containing colons and slashes.

### 4.6 New Consent Blueprint

A new `consent.py` blueprint handles the consent page and form submission:

`GET /authorize/consent?pending=<key>`
- Loads pending state (peek, do not consume)
- Loads client record and RS record from registry
- Renders consent page: client display name, resource summary,
  delegation targets (if any)

`POST /authorize/consent`
- Atomically consumes pending state
- On deny: redirects to `redirect_uri?error=access_denied&state=<state>`
- On approve: stores consent record(s), issues authorization code,
  redirects to `redirect_uri?code=<code>&state=<state>`

The consent page SHALL be rendered via a configurable template path
(defaulting to a built-in template) so that operators can apply
their own branding.

---

## 5. What This Does Not Change

- First-party clients (`require_consent: false`) -- no behavior change.
- `client_credentials` grant -- no user is involved; consent is meaningless.
- Device flow -- user interaction occurs at the IDP browser step; consent
  could be layered in at the verify/callback stage if needed but is
  out of scope for this ADR.
- Token exchange itself -- the exchange policy (`allowed_token_exchange_targets`,
  default-deny, non-transitive) is unchanged. Consent is informational;
  it does not alter what exchanges are permitted.
- Introspection, revocation, metadata -- unchanged.

---

## 6. Acceptance Criteria

All criteria met as of 2026-03-31.

1. [x] `require_consent` field implemented on `ClientRecord`.
2. [x] `pending_consent` store operations implemented and atomically consumed.
3. [x] Consent records stored and reused within TTL, keyed by `iss/sub` principal composite.
4. [x] `ClientRegistry.find_rs_by_resource()` inverted index implemented.
5. [x] Consent page renders correctly for both authorization and delegation
       surfaces, including when `allowed_token_exchange_targets` is empty.
6. [x] Deny path redirects with `error=access_denied`.
7. [x] First-party clients with `require_consent: false` are unaffected.
8. [x] Tests cover: consent bypass (first-party), consent shown (external),
       consent reuse within TTL, deny path, delegation panel present/absent.

Additionally implemented beyond the original criteria:

- `scopes_supported` added to the RFC 8414 metadata endpoint, derived from
  the `DEFAULT_REALM` IDP profile's `scopes` field.
- `MAX_SCOPES` reduced from 128 to 32 (aligned with production AS norms).
- Consent page UX: service access card (green accent), delegation card (amber
  accent), scopes listed; page framing emphasizes delegation rather than
  identity re-verification to reduce confusion with upstream IDP consent.

---

## 7. Consequences

### Positive

- Users are explicitly informed when an RS will impersonate them downstream.
- Consent model is extensible to semi-trusted external clients without
  changing the internal client experience.
- Delegation transparency is surfaced at exactly the right moment -- before
  any downstream access occurs, and within the same browser session as
  the original authentication.
- Consent is stored and reused; UX friction is low for repeat logins.

### Negative

- Additional session store complexity (pending consent, consent records).
- Consent page adds a round-trip in the authorization code flow for
  affected clients.
- Pending state TTL creates a narrow window where authentication results
  are held in store but not yet committed to a session -- this must be
  accounted for in storage backend sizing and TTL policy.
- Delegation consent shows maximum capability, not actual use, which
  may be confusing for users if the RS has a large `allowed_token_exchange_targets`
  list.

---

## 8. Alternatives Considered

### 8.1 IDP-Level Consent Only

Rely entirely on upstream IDP consent screens. Rejected because IDP
consent covers IDP-level scopes and claims; it has no visibility into
Credenza's token exchange topology or downstream delegation.

### 8.2 Out-of-Band Consent (Terms of Service)

Require users to accept a ToS that describes the delegation model.
Rejected because it is not contextual -- the user is not told at
authorization time which specific downstream services will be reachable.

### 8.3 Audit Logging as Substitute for Consent

Log all token exchange events and make them available to users on request.
Considered as a complement, not a substitute. Audit logging is already
present; it does not address the informed consent gap at authorization time.

### 8.4 Universal Consent for All Clients

Require consent for all clients, including first-party. Rejected because
it imposes UX friction with no security benefit for internally administered
tools where admin registration is already the authorization decision.

---

## 9. Summary

Credenza introduces a narrow, optional consent mechanism targeting two
gaps not covered by admin-time registry configuration alone: authorization
transparency for semi-trusted clients, and delegation transparency for
token exchange chains. The mechanism is opt-in per client registration,
preserves all existing behavior for first-party clients, and surfaces
delegation capability information at the point of authorization rather
than retroactively. The underlying token exchange policy and enforcement
model is unchanged.

---

## 10. Addendum A: Per-Client Claim Requirements

**Status:** Proposed, 2026-12-07; implemented on `ras_compat`.

### 10.1 Context

Some clients should be usable only by part of a realm's users: members of a group,
holders of a role, accounts from one issuer, or any other attribute the session carries. A public client such as a Claude custom connector or Claude Code is a typical
case: anyone can enter its `client_id`, so registering it does not limit who uses it.

Credenza has no way to say this today, so the limit has to live in the resource server.
The DERIVA MCP server has one (`DERIVA_MCP_CLIENT_REQUIRED_CLAIMS`): it compares the
claims in the `/introspect` response with a per-client requirement and refuses tokens that
do not match. That works, but it refuses too late. Credenza completes the login, shows the
consent page and issues a token; the resource server then rejects the token, and the
client can only report a generic failure. Claude Code, for example, says "Got new
credentials, but <server> rejected them on reconnect". The person is never told that
their account lacks a required group.

Keeping the requirement in both places, so Credenza can refuse early and the resource
server can still check, puts the same group list in two configurations that can drift
apart. A drift fails safe (the stricter list wins), but a looser Credenza list brings the
unexplained failure back.

### 10.2 Decision

1. A client registration MAY carry `required_claims`, naming any claims the session's
   userinfo carries, not only groups. Credenza is the single place this requirement is
   configured and enforced for that client.
2. Credenza checks it after the upstream login and session augmentation, in both login
   callbacks: the authorization code callback (before the consent check and before a code
   is issued) and the device flow callback. A person who does not satisfy it sees a page
   in the browser that says so.
3. Credenza checks it again when `/token` issues a token to the client, whatever the
   grant type, using the same function. Every way a client obtains a token passes the
   check, including grants added later (such as ADR-0007 refresh tokens).
4. A resource-server rule such as the DERIVA MCP server's stays optional. It is for
   deployments where the resource's operator does not control the Credenza client
   registry. Where the same operator controls both, the requirement is configured in
   Credenza only.

### 10.3 New ClientRecord Fields

```python
required_claims: dict[str, Any] = {}   # claim name -> required value or list of accepted values
denied_message: str = ""               # plain text shown on the refusal page
```

`required_claims` uses the matching rules of the DERIVA MCP server's rule, so a
requirement can move between the two unchanged:

- Each key is a claim name, resolved from the session's userinfo through the realm's
  claim map (the same resolution `/introspect` uses for `introspection_include_claims`).
  Any name works: `groups`, `roles` (including Keycloak's `realm_access.roles` through
  its preset), `email`, `iss`, or a claim an augmentation provider adds. A name the
  claim map does not know is read from userinfo directly.
- Several keys must all match (AND).
- A list of required values matches if any one is present (OR).
- A claim value that is a list matches if it contains a required value.
- A claim entry that is an object with an `id` (a group or role entry) is compared by its
  `id`.
- A missing or empty claim never matches.
- Required values are strings, integers or booleans. A boolean matches only a boolean
  (`true` does not match `1`).

The registry loader refuses a requirement that cannot be met or is ambiguous: a value
that is not an object, an empty claim name, an empty list, an empty string, a nested
list, an object value or a float.

Example:

```json
"required_claims": {
  "groups": ["https://auth.globus.org/<group-uuid>"],
  "roles": ["curator", "admin"]
},
"denied_message": "This application is limited to the project's curators. To request access, contact the project administrators."
```

An empty or absent `required_claims` means no requirement; existing clients are
unaffected. `credenza-manage` gets both fields in its field types: `required_claims` as
an object, `denied_message` as a string. `credenza-manage client add` does not need new
options; `set-field` covers both, and the registry validation it runs before writing
applies the loader's checks.

### 10.4 Insertion Points

**Login callback.** In `login.py` `callback()`, in the OAuth branch, after
`audit_session_attributes()` (augmentation, deferred or not, has run, so groups are
present) and before the consent check:

```
IDP authenticates user
  -> callback()
  -> session created, augmentation complete
  -> [oauth flow?]
       -> [client has required_claims?] --(no)--> consent check (section 4.1) -> code
                |
               yes
                -> [userinfo satisfies required_claims?] --(yes)--> consent check -> code
                                |
                               no
                                -> delete the new session
                                -> audit client_claims_denied
                                -> render refusal page (403)
```

Checking before consent means a person who will be refused is not first asked to approve
the delegation. No authorization code or pending-consent record is created for them.

**Device flow callback.** In `device.py` `device_callback()`, after augmentation, against
the client the device flow was started for. On a mismatch the new session ends, the flow
is marked denied (it stays verified, so the user code cannot be completed again by
another account), and the refusal page is shown without a return link. The polling
client then receives `access_denied` (RFC 8628 section 3.5).

**Token issuance.** In `token.py`, in every grant handler, before the token is returned:

| Grant                | Subject checked                                                 | On a mismatch                                   |
|----------------------|-----------------------------------------------------------------|-------------------------------------------------|
| `authorization_code` | the session created at the callback                             | session ends; `invalid_grant`                   |
| `device_code`        | the session created at the device callback                      | session and flow end; `access_denied`           |
| `token_exchange`     | the subject token's session, against the exchanging client     | `invalid_grant`; the subject's session is kept  |
| `client_credentials` | the service subject (the client's `additional_claims` and the adapter's claims) | `invalid_grant`                 |

For `authorization_code` and `device_code` this repeats the login check against the same
session; it matters when the requirement changed in between, and it means no grant can
skip the check.

The check is one function, `client_claims_unmet(client_rec, userinfo, realm)` in
`rest/helpers.py`, used at every point; the matching itself is in
`api/auth/client/claim_requirements.py`.

### 10.5 Refusal Page

The page uses the consent page's template and styling. It shows:

- The client's `consent_display_name` (or its `client_id`).
- A plain statement that the signed-in account is not authorized to use this
  application.
- The signed-in identity, so a person who used the wrong account can tell.
- `denied_message`, if set, as plain text (escaped).
- For the authorization code flow, a "Return to application" link to the redirect URI
  the client sent (already checked against `allowed_redirect_uris` at `/authorize`) with
  `error=access_denied`, an `error_description`, and the original `state`, so the client
  receives a standard OAuth error instead of waiting for a callback that never comes. The
  device flow page has no link; the polling client learns of the refusal from `/token`.

The page does not list the required claims or their values. It is served with status 403.

### 10.6 Groups Are Fixed at Login

User sessions created by the OAuth branch of the callback are `SessionType.USER`; the
background worker re-runs augmentation only for device sessions. The groups the check
reads are therefore those captured at login. A person removed from a group keeps the
session, and any token already issued from it, until the session ends; for these clients
`max_session_ttl_seconds` bounds that. The `/token` check does not change this, since it
reads the same session. Revocation within a session is a separate problem and is not
addressed here.

### 10.7 Audit

`client_claims_denied`, with `client_id`, the subject's identifiers (`audit_identity`:
`iss`, `sub`, `identity`), `realm`, `stage` (`login` or `token`), `unmet_claims` (the
claim names that failed, never their values), the `session_id` (or `base_session_id` for
token exchange), and `grant_type` at the token stage. At the login stage the `login` or
`device_login` event for the same session precedes it.

### 10.8 Moving a Requirement from a Resource Server to Credenza

1. Set `required_claims` (and `denied_message`) on the client and restart or reload
   Credenza.
2. Leave the resource server's rule in place until every session issued before step 1
   has ended (the client's `max_session_ttl_seconds`).
3. Remove the resource server's rule.

### 10.9 Acceptance Criteria

- A client without `required_claims` behaves exactly as before.
- A person who satisfies the requirement goes through consent (if required) and gets a
  code, as before.
- A person who does not satisfy it sees the refusal page, never the consent page; no code,
  pending-consent record or session remains.
- The "Return to application" link delivers `error=access_denied` with the original
  `state` to the registered redirect URI.
- The device flow callback refuses the same way; the polling client receives
  `access_denied` and the user code cannot be completed again.
- `/token` refuses every grant (section 10.4 table) when the subject does not satisfy
  the client's requirement, including a requirement changed between code issuance and
  redemption.
- Matching follows section 10.3 for any claim name, including group and role objects
  compared by `id`, claims resolved through a realm's claim map, and a missing claim
  never matching.
- The registry loader refuses the malformed requirements listed in section 10.3.
- `credenza-manage client set-field` accepts both fields with type checking.
- `client_claims_denied` is emitted at both stages without claim values.

### 10.10 Consequences

**Positive:**

- One configuration per client, in the client registry.
- A refused person is told why, in the browser, at the moment of login.
- The client receives a standard OAuth error.
- New grant types inherit the check through the `/token` path.

**Negative:**

- On hosts where Credenza enforces the requirement, no second component checks it; a
  Credenza defect in this check is not caught downstream. The tests in section 10.9
  carry that weight.
- The requirement is evaluated against login-time groups (section 10.6).
- The page shows `denied_message` as written; a misleading message is an operator error
  Credenza cannot detect.