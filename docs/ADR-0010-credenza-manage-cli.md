# ADR-0010: M2M Client Credential Provisioning CLI (`credenza-manage`)

## 1. Status

**Proposed**
Decision Date: 2026-09-01

### Review History

| Date       | Status   | Notes                                                                                                                       |
|------------|----------|-----------------------------------------------------------------------------------------------------------------------------|
| 2026-09-01 | Proposed | Initial draft                                                                                                               |
| 2026-12-01 | Proposed | Revised after review: durable robot daemons (Section 3.7), audit/revocation without an admin endpoint (Section 3.8), bearer-token default, deriva-py changes (Section 6.3), refresh tokens rejected (Section 4.6), `add-robot` one-step robot setup with secret inline in the deriva-py credential file by default and the server's default absolute lifetime (Sections 3.4, 3.7), bdbag keychain left to `service-login` with its 24 h limit noted (Section 6.3), planned server-host session listing/revocation without an admin endpoint (Section 3.9), `addrobot` reframed as the robot-daemon tool rather than a testing tool, `add-robot` idle TTL defaults to the absolute lifetime so robot sessions last 24 h regardless of activity (Sections 2.1, 3.7) |

---

## 2. Context

### 2.1 The Problem

webauthn2 (DERIVA's legacy session broker, being replaced by Credenza per ADR-0009) has
long supported a standalone local-testing posture that its eventual deprecation puts at
risk: a scripted setup with no dependency on an external IDP, used for non-routed
dev-machine and CI/GitHub-workflow test scenarios. Concretely, that workflow is:

1. Scripted setup/provisioning of the standalone stack.
2. Scripted provisioning of test accounts and attributes (e.g. an admin role).
3. Scripted session provisioning, storing session credentials into distinct cookie
   files.
4. Running actual client code (the ermrest test suite, curl, python-requests) against
   the stack using those credential files, sometimes juggling multiple distinct
   credential files across test cases in the same run.

`webauthn2-manage` (`webauthn/bin/webauthn2-manage`) supports this today via `adduser`/
`passwd`/`addattr`/`assign` against its local "database" provider (steps 1-2), with
sessions for step 3 obtained by logging in as those accounts. The concern: does
Credenza have an equivalent, or does dropping webauthn2 force every standalone/CI test
scenario to stand up a full IDP (Keycloak, etc.) just to run local tests?

A separate topic, unrelated to testing, is the **robot daemon**: a permanent,
project-specific worker process (for example one built on `PollingErmrestCatalog`)
that runs under a fabricated robot identity for months. `webauthn2-manage addrobot`
exists for this: it fabricates a robot identity and writes a session credential file
for it in one call. The daemon's credential must stay valid for the life of the
process, however active or idle it is. A robot that works on one iteration and then
silently starts acting as anonymous because its session expired is the failure to
avoid.

### 2.2 What Credenza Already Provides

- **No upstream IDP required.** The `client_credentials` grant
  (`_handle_client_credentials_grant()`, `credenza/rest/token.py`) authenticates a
  registered `ClientRecord` purely against `client_registry.json` via the
  `client_secret` adapter (`credenza/api/auth/client/adapters/impl/client_secret.py`) --
  no network call to any IDP.
- **Bearer header and cookie are interchangeable.** `extract_session_key()`
  (`credenza/api/common/util.py`) checks `Authorization: Bearer <token>` first, then
  falls back to the cookie named `COOKIE_NAME` (`"credenza"`, or `"webauthn"` in legacy
  mode -- `credenza/app.py`). Both resolve the same opaque value through
  `store.get_active_session_by_session_key()`. deriva-py's
  `DerivaBinding.set_credentials()` (`deriva-py/deriva/core/deriva_binding.py:215-227`)
  accepts either a `bearer-token` or a `cookie` key and prefers `bearer-token` when
  both are present.
- **Fabricated roles/claims flow through untouched.** `additional_claims` configured on
  a `ClientRecord` are merged into the issued session's userinfo via `merge_userinfo()`
  (`credenza/rest/token.py`), the same dict a real login would populate. `sub` is
  deterministic -- it's the client_id itself (`client_secret.py`). In legacy mode
  `make_session_response()` builds the `attributes[]` array from the client identity
  plus the `groups`, `roles`, `resources`, `scopes` and `claims` keys
  (`credenza/rest/session.py:354-360`), so a `roles` claim is the counterpart of
  `webauthn2-manage assign`. `session_type` (SERVICE vs USER) never appears in the
  response, so a resource server reading `GET`/`PUT /session` cannot distinguish a
  `client_credentials`-issued identity from a real login.
- **Resource binding is satisfied by the real DERIVA-side proxy.** SERVICE sessions
  enforce a resource-binding check on every `/session` call
  (`credenza/rest/session.py`): the caller's `resource=` query params must intersect
  `session.allowed_resources`. `ClientSessionCachedProxy`
  (`webauthn/webauthn2/util.py:437`), which is what ermrest/hatrac actually use to
  validate sessions (a `deriva-serverlib` migration is in progress to replace it, but
  this is today's mechanism), always appends `resource=` on every
  `PUT /authn/session` call, defaulting to `["urn:deriva:rest:service:all"]`. So a
  client whose `default_resources` includes that URI satisfies the check
  automatically, with no explicit `resource=` needed at token-request time --
  `validate_resources_for_client()` (`credenza/rest/token.py`) falls back to
  `default_resources` when the token request doesn't specify one.
- **Sliding extension through the proxy, within hard bounds.** The proxy `PUT`s
  `/authn/session` on each cache miss (its cache holds a session for 60 s), which
  slides a SERVICE session's expiry forward by its idle TTL (`session.py`
  `_extend_session()`, `session_store.py` `update_session()`). Two bounds apply
  regardless of use:
  - **Idle TTL** -- `max_session_ttl_seconds`, default 1800 s, the `expires_in`
    returned at issuance.
  - **Absolute lifetime** -- `absolute_session_lifetime_seconds`, default 86400 s,
    clamped by the server-wide `MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS` (default
    86400 s, `token.py`). When it is reached, `get_active_session_by_session_key()`
    deletes the session outright (`session_store.py` `enforce_absolute_cap()`).

  A session also disappears if the session store loses it (a restarted Memory backend,
  a flushed Redis/Valkey). So no single minted token outlives a day by default.

In short: one `ClientRecord` per M2M identity (client_secret adapter, `additional_claims`
for roles/groups, `default_resources` matching the deployment's `session_resource_ids`)
already gets a caller a fully-formed session with zero upstream IDP dependency, via a
single `client_credentials` POST -- functionally equivalent to a webauthn2 test
account plus a login for the test case, and equally usable for any other M2M service
credential Credenza is meant to issue, robot daemons included. What it does not give
is a token that lives forever; Section 3.7 covers how a durable robot stays
authenticated anyway, replacing `addrobot`.

### 2.3 The Gap

What's missing is tooling, not capability, and the gap isn't specific to testing:

- `client_registry.json` has no management CLI at all. Every `ClientRecord` today is
  hand-edited JSON, including the secret-hashing step (`credenza/api/common/crypto.py`
  has a verify-side hasher registry but no generator). `webauthn2-manage` provides
  `adduser`/`passwd`/`addattr` against a live database; there is nothing equivalent for
  Credenza's registry file, for a test persona or for any other M2M client.
- Nothing on the Credenza side mints a token and writes it out in the shape existing
  client code expects. deriva-py's `get_credential()` reads a JSON file keyed by
  hostname (`{hostname: {"bearer-token": token}}` or `{hostname: {"cookie":
  "name=value"}}`). deriva-py's own `deriva-credenza-auth-utils service-login` can
  produce that file, but it requires deriva-py on the provisioning host and does not
  write cookie jars for curl/requests-based test suites.
- Nothing renews a robot's credential. `DerivaBinding.set_credentials()` installs the
  bearer token or cookie once, at construction; no deriva-py code path re-acquires a
  token when the session ends. Combined with the proxy's anonymous fallback (Section
  3.7), a long-running daemon fails silently after at most the absolute lifetime.

This ADR proposes a single CLI, `credenza-manage`, to close the first two gaps as a
general-purpose registry/credential tool, plus a client-side renewing credential in
deriva-py (Sections 3.7 and 6.3) to close the third. Standalone/CI test-identity
provisioning (Section 2.1) is the scenario that surfaced the need and is used
throughout as a worked example, but the tool itself is not test-specific: it is the
convenient way to provision *any* M2M client's registry entry and mint credentials for
it, the same way an operator would today by hand-editing `client_registry.json` and
running a manual `curl` against `/authn/token`.

---

## 3. Decision

Add `credenza-manage`: a CLI that manages `ClientRecord` entries directly in
`client_registry.json` (secret hashing included) and mints `client_credentials` tokens
into deriva-py-compatible credential files. Durable robots hold their client secret
and re-mint short-lived tokens themselves, through a renewing credential added to
deriva-py; `credenza-manage add-robot` sets up both sides in one command. No admin
endpoint is added to Credenza.

### 3.1 Location, Packaging, and Style

Introduce a repo-root `bin/` directory, mirroring `webauthn/bin/`'s layout (Credenza
currently has no `bin/` and no installed console scripts):

- `bin/credenza-manage` -- new script.
- `pyproject.toml` gains `[tool.setuptools] script-files = ["bin/credenza-manage"]`.
  This is the setuptools mechanism for installing a file verbatim onto `PATH` (as
  opposed to `[project.scripts]`/`console_scripts`, which requires an importable
  `module:function` target). It's the right fit here specifically because the script
  is a single self-contained file with a `def main(argv=None)` guarded by
  `if __name__ == "__main__"` -- no refactor into an importable package is needed;
  `pip install .` (or `-e .`, the repo's existing dev install step) puts
  `credenza-manage` on `PATH` as-is.

`credenza-manage` is built on Python's stdlib `argparse`, with one subparser per
command (`add_subparsers()`) -- the same pattern deriva-py's own
`credenza_auth_utils.py`/`CredenzaAuthUtilCLI` already uses, and a better fit than
hand-rolled `sys.argv` parsing given how many optional flags several of these
subcommands take (Section 3.4). Its command *vocabulary* borrows from
`webauthn2-manage` (one verb per action, positional arguments where the schema
allows it), adapted because `ClientRecord` has substantially more fields than a
webauthn2 user row.

The credential-minting subcommand (Section 3.4) performs a real HTTP
`client_credentials` POST via `requests`, exactly what a real client would send -- it
never fakes the grant path in-process, so it exercises the same adapter authentication
and resource validation a real consumer would hit, and surfaces resource-binding
misconfiguration (Section 2.2) at provisioning time rather than at first real use.

`credenza-manage` imports Credenza internals directly where server-fidelity matters:
`credenza.api.auth.client.client_registry.load_client_registry` (validation),
`credenza.api.common.grant_type.GrantType` (canonical grant-type strings), `bcrypt`
(already a core dependency in `pyproject.toml`, no new dependency needed). It does not
depend on deriva-py.

### 3.2 Registry File Handling

The CLI edits the **raw JSON document** (`{"version": ..., "clients": {...}}`) directly
with `json.load`/`json.dump`, changing only the fields a given subcommand touches. It
does not build entries by constructing `ClientRecord` objects and serializing them
back: `load_client_registry()` fills in defaults, normalizes list fields, and attaches
a computed `fingerprint`, so round-tripping through it would rewrite an operator's
hand-edited entry rather than preserve it. `load_client_registry()` is used only for
post-write validation, described next.

- After every write, the result is reloaded through the real `load_client_registry(path)`
  to catch schema violations immediately (e.g. `default_resources` not a subset of
  `allowed_resources`, enforced in `ClientRecord.__post_init__`) using the server's own
  validation rather than reimplementing it. On failure, the pre-write backup is
  restored and the error is reported.
- Writes are atomic: written to `<path>.tmp`, then `os.replace()` over the target, with
  one `<path>.bak` snapshot of the pre-write content kept for manual recovery.
- The CLI records operator-metadata fields on the entries it touches: `created_at`
  (set by `add-client` and `add-robot`), `secret_rotated_at` (set by `add-client`,
  `add-robot` and `secret`), both ISO 8601 UTC, and `"kind": "robot"` (set by
  `add-robot`). `load_client_registry()` reads only the keys it knows
  (`client_registry.py:531-557`) and ignores the rest, so these fields need no server
  change and do not enter the client fingerprint. Entries created by hand simply lack
  them.

### 3.3 Secret Handling

The client secret is a machine credential, like an API key or an SSH private key: it
authenticates the client application itself, is never typed by a person, and is meant
to be held by the client's host (its mode-0600 deriva-py credential file, a separate
mode-0600 secret file, or a secret store; Section 3.7). It is not a
user password, and webauthn2's user/password model is only the vocabulary this CLI
borrows, not the security model it follows.

- Secrets are generated with `secrets.token_urlsafe(32)` when not supplied, the same
  convention already used for session keys (`session_store.py`).
- Stored as `"bcrypt:" + bcrypt.hashpw(secret.encode(), bcrypt.gensalt()).decode()`,
  matching the `stored.startswith("bcrypt:")` prefix convention
  `verify_secret_candidate()`/`_bcrypt` already expect (`crypto.py`).
- Plaintext secrets are never written to the registry file. `add-client`, and
  `secret` without a target option, echo a generated secret to stdout exactly once --
  capturing it is the operator's responsibility. `add-robot`, and `secret` with a
  target option, write the secret straight to where the robot reads it and never
  print it, keeping it out of terminals and shell history.
- Only confidential (`client_secret` adapter) clients are supported. A `--public`
  (no-secret/PKCE) option is deliberately not built: `client_credentials` always
  requires adapter authentication, so a public client cannot use the minting
  subcommand -- adding that option now would be unused surface.

### 3.4 Subcommands

```
credenza-manage add-client <client_id>
    [--desc <text>] [--realm <realm>]
    [--resources urn:a,urn:b]      (default: urn:deriva:rest:service:all;
                                     sets both allowed_resources and default_resources)
    [--scopes a,b]                 (default: []; sets both allowed_scopes and default_scopes)
    [--max-session-ttl <seconds>]  (idle TTL; server default 1800)
    [--absolute-lifetime <seconds>] (hard cap per token; must be >= --max-session-ttl)
    [--secret <value>]             (default: auto-generate, printed once)
    [--claims '<json object>']     (seeds additional_claims, e.g. '{"roles":["admin"]}')

    Create a ClientRecord (client_secret adapter,
    allowed_grant_types=["client_credentials"]). Prints the client's secret once if
    generated.

    Resources and scopes are per-client because they are the client's policy: the
    upper bound on what its tokens may be used for. Resources are an audience
    restriction (a token bound to one resource server cannot be replayed at another);
    for a DERIVA robot the default urn:deriva:rest:service:all makes the check a
    no-op. Scopes are optional and largely unused by DERIVA today.

    --absolute-lifetime is refused when shorter than the idle TTL, so the expires_in a
    token response carries is always an honest upper bound on that token's life (the
    renewal schedule in Section 3.7 depends on this).

credenza-manage add-robot <client_id> <hostname>
    [--desc <text>] [--realm <realm>] [--resources ...] [--scopes ...] [--claims ...]
    [--absolute-lifetime <seconds>] (default: the server's, 86400 s)
    [--max-session-ttl <seconds>]   (idle TTL; default: equal to the absolute lifetime;
                                     must not exceed it)
    [--deriva-cred <path>]          (default: deriva-py's default credential file in the
                                     home directory of --owner, or of the current user)
    [--secret-file <path>]          (keep the secret in this file instead of inline)
    [--owner <user>]                (chown the written files to the daemon's account;
                                     requires root)
    [--token-url <url>]             (default: https://<hostname>/authn/token)
    [--check [--check-timeout <seconds>]]
    [--export <path>]               (write a setup bundle instead of local files)

    Set up a robot daemon (Section 3.7) in one step:
      1. Create the client as add-client would, with robot defaults:
         allowed_grant_types=["client_credentials"], an idle TTL equal to the
         absolute lifetime (so a session lasts its full lifetime regardless of the
         robot's activity; Section 3.7), and "kind": "robot" (Section 3.2).
      2. Generate the secret. It is never printed.
      3. Write a client-credentials entry for <hostname> into the deriva-py credential
         file (Section 6.3), with the secret inline. With --secret-file, write the
         secret to that file (mode 0600) and have the entry name the file instead.
         Other entries in the credential file, and other keys in <hostname>'s entry,
         are left in place. A new credential file is created with mode 0600.
      4. With --owner, chown the credential file (when created) and the secret file to
         that account.

    The secret goes inline by default: the credential file is already mode 0600 and
    already holds bearer secrets, and one file is the simplest setup for a robot on the
    same host as the catalog. --secret-file suits containers and secret stores (Docker
    and Kubernetes secrets, Vault agents), which deliver secrets as mounted files.

    add-robot never writes the bdbag keychain (Section 6.3).

    --check verifies the robot end to end: it mints a token from the stored secret,
    calls GET /authn/session with it, prints the identity and attributes the robot
    will have, and revokes the token. It retries the mint until --check-timeout
    (default 10 s) to allow for CLIENT_REGISTRY_RELOAD_INTERVAL (Section 3.5); against
    a server that does not reload the registry it fails until the server is
    restarted, and says so.

    --export is for a robot on another host, where credenza-manage cannot write files:
    instead of steps 3-4 it writes a bundle (hostname, token URL, and the
    client-credentials entry with the secret inline) to <path> with mode 0600. On the
    robot host, `deriva-credenza-auth-utils install-robot <path>` (Section 6.3)
    installs it and deletes the bundle. Moving the bundle between hosts (scp, a secret
    store) is the operator's responsibility; it carries the secret, as copying the
    secret by hand would. --export cannot be combined with --deriva-cred,
    --secret-file, --owner or --check.

credenza-manage del-client <client_id>
    Remove a client entry.

credenza-manage disable <client_id> [--revoke-sessions]
credenza-manage enable <client_id>
    Set the entry's existing `enabled` flag. A disabled client cannot mint new tokens;
    its entry, claims and secret hash are kept for re-enabling or audit.
    --revoke-sessions (planned, Section 3.9) also ends the client's live sessions.

credenza-manage sessions <client_id>                      (planned, Section 3.9)
credenza-manage revoke-sessions <client_id>               (planned, Section 3.9)
    List, or end, the client's live sessions, reading the server's session store
    directly. Run on the Credenza host with the server's configuration.

credenza-manage secret <client_id> [<new-secret>|random]
    [--deriva-cred <path> | --secret-file <path> | --export <path>]
    [--owner <user>]

    Rotate a client's secret. The old secret stops working as soon as the server sees
    the change (Section 3.5). Without a target option, prints the new secret once if
    generated. With one, writes it where the robot reads it and never prints it:
      --deriva-cred: replace client_secret in every client-credentials entry for
                     <client_id> in that credential file (an entry that names a
                     client_secret_file is reported, not changed; use
                     --secret-file for it)
      --secret-file: rewrite that secret file atomically
      --export:      write a bundle for install-robot on another host, as add-robot
    A running robot picks up the new secret at its next renewal, with no restart
    (Section 6.3).

credenza-manage set-claim <client_id> <key> <json_value>
credenza-manage unset-claim <client_id> <key>
    Incrementally edit additional_claims after creation, e.g.:
      set-claim test-admin roles '["admin","curator"]'

credenza-manage list
    One row per client: client_id, kind, enabled, realm, created_at,
    secret_rotated_at, idle TTL, absolute lifetime, and the additional_claims keys.
    Fields the entry lacks print as "-".

credenza-manage show <client_id>
    The full entry. Secrets always redacted to "<hash present>".

credenza-manage mint <client_id> <hostname>
    [--secret <value> | --secret-file <path> | prompt via getpass]
    [--token-url <url>]             (default: https://<hostname>/authn/token)
    [--resource urn:... (repeatable, default urn:deriva:rest:service:all)]
    [--scope <name> (repeatable)]
    [--ttl <seconds>]               (sent as requested_ttl_seconds; server clamps it)
    [--deriva-cred <path>]          (also write/merge a deriva-py credential file)
    [--cookie]                      (deriva-cred form: cookie instead of bearer-token)
    [--cookie-name <name>]          (for --cookie and --cookiejar; default: credenza;
                                     use "webauthn" for legacy deployments)
    [--cookiejar <path>]            (also write/merge a Netscape-format cookie file)

    POSTs a real client_credentials grant to the token URL and prints the access token
    to stdout -- nothing else -- so it can be captured directly
    (TOKEN=$(credenza-manage mint ...)), exported, or piped, without assuming any
    particular client format.

    --deriva-cred writes/merges <path> in deriva-py's credential shape:
      default:  {hostname: {"bearer-token": <token>, "auth_type": "service"}}
      --cookie: {hostname: {"cookie": "<cookie-name>=<token>"}}
    The default is byte-for-byte the entry deriva-py's own service-login writes
    (credenza_auth_utils.py:238, 353), so deriva-py tooling treats the two
    interchangeably. Merges into any existing JSON content in <path> for other
    hostnames, leaves other keys in <hostname>'s entry (such as client-credentials)
    in place, and creates the file with mode 0600, as deriva-py's write_credential()
    does.

    --cookiejar writes/merges a Netscape-format cookie file at <path> (domain
    <hostname>, name <cookie-name>, value <token>) via the stdlib
    `http.cookiejar.MozillaCookieJar`, directly usable as `curl -b <path>` or loaded
    into a `requests.Session` -- the format the ermrest test-suite workflow in
    Section 2.1 already juggles multiple credential files as.

    --deriva-cred and --cookiejar are independent and may both be given; neither is
    required, and stdout output happens regardless.
```

The token is an access token only. `client_credentials` never returns a refresh token
(RFC 6749 Section 4.4.3; `token.py` returns `access_token`, `token_type` and
`expires_in`), so a minted token lives within the bounds in Section 2.2 and is then
gone. `mint` has no "extend existing session" mode: each call is simply a fresh
mint. `mint` works for any registered confidential client, not just fabricated test
identities -- it's the same action an operator would otherwise perform by hand with
`curl` against `/authn/token`.

`mint` is a one-shot tool for tests, CI and ad hoc use. It is not how a durable robot
stays authenticated; that is Section 3.7.

There is no `reload` subcommand (Section 3.5): a script calling `add-client` then
`mint` against a deployment with `CLIENT_REGISTRY_RELOAD_INTERVAL` set must still wait
at least that many seconds between the two calls, or `mint` will fail against the
not-yet-reloaded registry.

### 3.5 Registry Hot-Reload

`app.config["CLIENT_REGISTRY"]` is loaded exactly once, at `create_app()` time
(`credenza/app.py`), and never revisited. Without a reload path, every
`credenza-manage add-client`/`secret`/`set-claim`/`disable` call is invisible to a
running server until it is restarted -- silently breaking the scripted-provisioning
story this CLI exists for.

**Rejected: a local signal or watched-file trigger.** Better than a network endpoint
(no new network-reachable action, no standing secret), but it still requires PID or
signal-delivery plumbing, and process managers used in real deployments (mod_wsgi,
gunicorn) already reserve `SIGHUP` for their own worker-lifecycle semantics, making a
custom in-app handler for it fragile and deployment-specific to verify.

**Decision: opt-in, TTL-bounded mtime check at the point of use, no trigger at all.**
Introduce a `get_client_registry(app)` accessor that replaces every direct
`current_app.config["CLIENT_REGISTRY"]` read (9 call sites across `token.py`,
`authorize.py`, `introspect.py`, `device.py`, `consent.py`, `login.py`). When a new
config value `CLIENT_REGISTRY_RELOAD_INTERVAL` (seconds, default `0`) is nonzero, the
accessor stats the registry file at most once per interval (a monotonic-clock gate, not
a per-request stat) and reloads via the real `load_client_registry()` if its mtime has
advanced:

```python
def get_client_registry(app) -> ClientRegistry:
    interval = app.config.get("CLIENT_REGISTRY_RELOAD_INTERVAL", 0)
    if not interval:
        return app.config["CLIENT_REGISTRY"]

    now = time.monotonic()
    if now - app.config.get("_CLIENT_REGISTRY_CHECKED_AT", 0) < interval:
        return app.config["CLIENT_REGISTRY"]

    with _registry_reload_lock:
        if time.monotonic() - app.config.get("_CLIENT_REGISTRY_CHECKED_AT", 0) < interval:
            return app.config["CLIENT_REGISTRY"]
        app.config["_CLIENT_REGISTRY_CHECKED_AT"] = time.monotonic()

        path = app.config.get("CLIENT_REGISTRY_FILE", "config/client_registry.json")
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return app.config["CLIENT_REGISTRY"]
        if mtime <= app.config.get("_CLIENT_REGISTRY_MTIME", 0):
            return app.config["CLIENT_REGISTRY"]

        try:
            reloaded = load_client_registry(path)
        except Exception as ex:
            logger.error(f"client_registry_reload_failed: {ex}")
            audit_event("client_registry_reload_failed", error_type=type(ex).__name__)
            return app.config["CLIENT_REGISTRY"]  # keep serving the last-good registry

        app.config["CLIENT_REGISTRY"] = reloaded
        app.config["_CLIENT_REGISTRY_MTIME"] = mtime
        audit_event("client_registry_reloaded", client_count=len(reloaded.clients))
        return reloaded
```

This closes the gap with no new authorization surface at all, because there is no
separate trigger action to authorize:

- **Default-off, matching this codebase's convention for anything that changes runtime
  behavior automatically** (the same fail-closed-by-default posture as
  `allowed_introspection_resources` and the admin-claim gates elsewhere). Production
  deployments that want "registered clients can't change without a deliberate
  restart" as an implicit control keep exactly that, unchanged.
- **A standalone/CI deployment opts in** with a short interval (e.g. `1` or `2`
  seconds). A script pausing for at least that interval between `credenza-manage
  add-client` and `credenza-manage mint` needs no explicit reload subcommand and no
  endpoint to call -- reproducing the `webauthn2-manage` CI script's shape (Section
  2.1): every provisioning step is a plain CLI call, with a short wait replacing what
  would otherwise be a service-restart step.
- **Fails safe on a bad edit.** If a hand-edited or partially-written registry fails
  `load_client_registry()`'s validation, the server logs and audits the failure and
  keeps serving the last-known-good registry rather than breaking every request that
  touches it.
- **No torn reads.** `credenza-manage`'s own atomic write (`<path>.tmp` +
  `os.replace()`, Section 3.2) guarantees the mtime jump always corresponds to a
  complete, valid JSON file.
- **Bounded overhead.** At most one `os.path.getmtime()` call per
  `CLIENT_REGISTRY_RELOAD_INTERVAL` seconds, process-wide -- not per request.

Known limitation, explicitly out of scope: in a multi-worker deployment
(`processes>1`), each worker independently loads and independently polls, so a change
becomes visible worker-by-worker rather than atomically across the fleet -- the same
class of process-local-state limitation `FixedWindowJitterLimiter`
(`credenza/api/common/rate_limit.py`) already has for rate limiting in multi-worker
deployments. This is a non-issue for `processes=1` (the standalone/CI target of this ADR,
per `config/wsgi_credenza.conf.in`); a multi-worker production deployment should keep
`CLIENT_REGISTRY_RELOAD_INTERVAL=0` and manage registry changes via deliberate
restarts, as it does today.

### 3.6 Example: Standalone/CI Test-Identity Provisioning

Applying the general-purpose tool to the scenario in Section 2.1:

| Step                                    | Mechanism                                                                                              |
|-----------------------------------------|--------------------------------------------------------------------------------------------------------|
| 1. Scripted stack setup                 | Unchanged -- existing standalone/Compose provisioning                                                  |
| 2. Provision test accounts + attributes | `credenza-manage add-client <persona> --claims '{"roles":["admin"]}'`                                  |
| 2b. Wait for the registry to reload     | Sleep >= `CLIENT_REGISTRY_RELOAD_INTERVAL` (Section 3.5) before step 3                                 |
| 3. Provision session, store cred file   | `credenza-manage mint <persona> <hostname> --deriva-cred <file>` and/or `--cookiejar <file>`           |
| 4. Run client code against cred files   | Unchanged -- deriva-py reads the credential file; curl/python-requests read Netscape-format cookie files |

A test run is shorter than the default idle TTL and absolute lifetime, so one mint per
persona per run is enough.

Steps 2 and 3 remain two calls, as they were with webauthn2. Keeping them separate is
intentional and generalizes beyond testing: a client's registry entry (roles,
resources, scopes) is durable, version-controllable policy state meant to be defined
once and reused; minting a
credential from an existing entry is a cheap, repeatable action that shouldn't require
re-specifying that policy every time -- true whether the client is a disposable CI
persona or a long-lived production service integration.

### 3.7 Durable Robot Daemons

A robot daemon (Section 2.1) runs indefinitely; no minted token does (Section 2.2).
Worse, the end of a token is not reliably visible to the daemon:
`ClientSessionCachedProxy.get_session()` returns an empty session for any non-200
answer from `PUT /authn/session` (`webauthn/webauthn2/util.py:494-498`), so ermrest and
hatrac treat a request bearing a dead token as anonymous. Where the catalog's ACLs
refuse anonymous access, the daemon gets 401/403. Where they allow anonymous reads, a
query quietly returns fewer rows, or none, and the daemon concludes there is no work.
A daemon therefore cannot wait for an error to learn that its token has died.

**Decision: the durable credential is the client secret; tokens are disposable and
the client renews them on a schedule.** The daemon holds its client secret -- inline in
its mode-0600 deriva-py credential file by default, or in a separate mode-0600 secret
file, e.g. one mounted from a secret store -- and runs the `client_credentials` grant
itself. `credenza-manage add-robot` (Section 3.4) creates the client and writes the
robot's side of this in one command. The renewal works as follows:

1. Mint a token at startup.
2. Mint a replacement when 80% of the current token's `expires_in` has elapsed,
   whether or not the token has been used. Each mint starts a new session, so both the
   idle TTL and the absolute lifetime start over; the daemon never presents a token
   near either bound, whatever those bounds are set to. Because `add-client` and
   `add-robot` keep the absolute lifetime at or above the idle TTL (Section 3.4),
   `expires_in` is always a safe basis for the schedule. (A hand-edited entry that
   sets a shorter absolute lifetime breaks this; the token then dies before the
   schedule replaces it.)
3. After switching to the new token, revoke the old one through `/authn/revoke`
   (RFC 7009), authenticating as the robot as Credenza requires of confidential
   clients, so the daemon leaves at most one live session behind -- the same pattern
   `deriva-credenza-auth-utils login` uses for a replaced token
   (`credenza_auth_utils.py:584-588`).
4. As a backstop for a token lost early (session-store flush, Credenza restart on a
   Memory backend), re-mint once and retry on a 401 response.
5. If a scheduled renewal fails -- Credenza unreachable, or a just-rotated secret the
   server has not loaded yet -- keep using the current token and retry shortly. At
   that point the token still has at least a fifth of its `expires_in` left, so a
   brief outage or a rotation in progress costs the daemon nothing. Each failure is
   logged as an error, so a robot whose client has been disabled, or whose secret
   was rotated without updating its copy, is visible before its current token runs
   out.

This needs no new Credenza code and no refresh tokens: re-running `client_credentials`
is the standard OAuth equivalent of refreshing for a confidential client. With
`add-robot`'s defaults the cost is one `/authn/token` POST per robot about every 19
hours (80% of 24 hours). The renewal logic lives in deriva-py, so every
`DerivaBinding`-based daemon (`ErmrestCatalog`, `PollingErmrestCatalog`, `HatracStore`)
gets it by changing its credential file, not its code (Section 6.3).

Robot clients use the server's default absolute lifetime (24 hours), like any other
client, and `add-robot` sets their idle TTL equal to it. A robot's session therefore
lasts exactly its absolute lifetime, regardless of the robot's activity; the
server's 30-minute default idle TTL, which suits interactive use, plays no part.
`expires_in` then reports the full lifetime, so the robot renews about every 19 hours
and has about 5 hours of margin (step 5) for an outage or a rotation in progress. A
deployment that wants shorter sessions passes `--absolute-lifetime`: a robot's session
lasts whatever value is given, and the idle TTL follows it.

The trade-off of the long idle TTL: a stolen token that is not used lives up to the
absolute lifetime rather than 30 minutes. A stolen token that is used was already
bounded only by the absolute lifetime, so the difference is small. The absolute
lifetime also bounds how long an already-issued token keeps working after the robot's
client is disabled or its secret rotated (Section 3.8), and how long a keychain token
from `service-login` lasts for bag fetches (Section 6.3).

The alternatives of one very long-lived token and of refresh tokens for
`client_credentials` are rejected in Sections 4.5 and 4.6.

### 3.8 Audit and Revocation Without an Admin Endpoint

This ADR adds no admin endpoint to Credenza. Audit and revocation therefore work at the
registry level, plus the planned server-host session commands (Section 3.9):

- **Audit.** `list` and `show` read the registry. They show which clients exist,
  whether each is enabled, its claims and lifetimes, and -- for entries the CLI
  created -- when it was created and when its secret was last rotated (Section 3.2).
- **Revocation.** `disable`, `secret` (rotation) and `del-client` each stop the client
  from minting new tokens once the server sees the change (Section 3.5). A robot
  following Section 3.7 can then no longer renew: it keeps working on its current
  token until that token reaches its absolute lifetime (at most 24 hours at the
  server default), logging each failed renewal, and then stops.
- **Tokens already issued** stay valid until they reach their idle TTL or absolute
  lifetime. The bound is the client's absolute lifetime, 24 hours at the server
  default. A token's own holder can end it at any time through `/authn/revoke`. Ending
  them sooner from the operator side is the planned `revoke-sessions` (Section 3.9).
- **Last use** is not recorded in the registry. Each issuance is in the audit log as
  a `token_issued` event carrying the `client_id`, and sliding use shows up as
  `session_updated` events for the same `session_id`. `credenza-manage` does not read
  the audit log. The planned `sessions` command (Section 3.9) shows the age and last
  activity of a client's live sessions; for anything older, the audit log is the
  record.

### 3.9 Planned: Session Listing and Revocation from the Server Host

**Status: planned, intended for implementation, not part of the initial delivery.**
Sections 3.1-3.8 stand on their own; this section is a follow-on phase.

Operator-side revocation of live sessions needs no admin endpoint. An operator logged
into the Credenza host, able to read its configuration, already has full access to
the session store; a CLI command that uses that access adds convenience, not
privilege. Three commands:

- `credenza-manage sessions <client_id>` lists the client's live sessions: session
  id, `created_at` (age), `updated_at` (last activity), `expires_at` and absolute
  expiry. This answers "how old is this robot's session, and when did it last do
  anything".
- `credenza-manage revoke-sessions <client_id>` ends them.
- `credenza-manage disable <client_id> --revoke-sessions` does both halves of
  revoking a robot in one step. `revoke-sessions` alone does not stop a robot: its
  next renewal (Section 3.7) mints a fresh token. It must follow `disable` or a
  secret rotation.

How they work:

1. Load the server's configuration -- storage backend, store credentials, and the
   session encryption key if sessions are encrypted (`SessionStore` takes a
   `crypto_codec`).
2. Build a `SessionStore` from Credenza's own code, so sessions are read and deleted
   exactly as the server does it.
3. Walk `list_session_ids()`, read each session, and select SERVICE sessions whose
   `sub` is the client_id.
4. For `revoke-sessions`, delete each with `delete_session()`, which also removes both
   key mappings, and emit an audit event per deleted session. A concurrent `PUT
   /session` cannot bring a deleted session back: `update_session()` finds the key
   mapping gone and answers 404 (`session_store.py`).

Limits:

- **Shared backends only.** Redis/Valkey, PostgreSQL and SQLite are reachable from a
  second process. The Memory backend lives inside the server process; there, only a
  restart ends sessions, and it ends all of them. Memory is a dev/CI backend, so this
  is acceptable.
- **Up to 60 s to take effect.** `ClientSessionCachedProxy` caches a session for 60 s,
  so ermrest and hatrac may honor a deleted session that long.
- **A full scan.** Every session is read to find the client's; on PostgreSQL that is
  the known inefficient key scan. Fine for an occasional operator action, not for a
  scripted loop.
- **Server privileges.** The commands need the server's configuration and store
  credentials, so in practice run as root or the Credenza service account on the
  Credenza host -- the privilege level revocation should require. Unlike the rest of
  `credenza-manage`, they touch the session store, not only the registry file
  (Section 5.3).
- Where the audit events from a separate process land (the server's audit log or the
  CLI's own output) is to be settled during implementation.

---

## 4. Alternatives Considered

### 4.1 In-Process Session Minting (Bypass HTTP)

Have the CLI import `SessionStore` and call `create_session()` directly, skipping the
HTTP round-trip and adapter authentication.

**Rejected.** This would not exercise the actual grant/adapter/resource-validation code
a real client goes through, making the tool less faithful to what a real consumer
experiences and more likely to drift from server behavior over time. `mint` performs a
genuine HTTP POST for the same reason `credenza-device-helper` always does.

### 4.2 Standalone Local IDP (Keycloak Dev Realm, etc.)

Stand up a lightweight Keycloak (or similar) instance pre-seeded with test users for
every standalone/CI scenario, as a drop-in replacement for webauthn2's local "database"
provider.

**Rejected as the default path.** This is exactly the overhead Section 2.1 is trying
to avoid (deploying a full IDP just to run local tests). It remains a valid
option for scenarios that specifically need to exercise the OIDC login/callback path
itself (e.g. testing claim-mapping or consent UI), but is unnecessary for the
credential-provisioning scenario this ADR addresses.

### 4.3 Store the Client Registry in the Persistent Session Store

Instead of a hot-reloaded file (Section 3.5), move `ClientRecord` entries into the
same backend that already holds sessions (Redis/Valkey, PostgreSQL, SQLite, Memory),
so `credenza-manage` writes would be visible immediately with no polling at all.

**Deferred, not pursued in this ADR.** Two problems, not one:

- **Durability coupling.** Sessions are disposable by design -- losing them just means
  affected users log in again. The registry is authoritative, non-regenerable
  configuration: every M2M client, its secret hash, and its policy. Today, a
  deployment's session-store backend is chosen based on how much it matters if
  sessions disappear (of the four supported backends -- Memory, Redis/Valkey,
  PostgreSQL, SQLite -- only Memory and Redis/Valkey are treated as acceptable to
  lose). Putting the registry in that same store would force every deployment's
  storage choice to also satisfy "can we ever afford to lose this," which is a
  materially different requirement than the one that choice is
  made against today.
- **Bootstrap.** Something still has to seed the store on first start, which means the
  file-based path doesn't disappear -- either it remains as the bootstrap source (so
  the store becomes a second representation that must stay in sync with it, not a
  replacement for it), or `credenza-manage` (or an admin UI) would need to become a
  complete editor for every `ClientRecord` field with no JSON-file escape hatch for
  anything it doesn't have a flag for yet -- a much larger surface than the
  read-modify-write-and-validate approach in Section 3.2.

A store-backed registry would only earn those costs if the actual goal were
multi-instance/HA config propagation in production -- the one limitation the
file+mtime design in Section 3.5 explicitly accepts (each worker/instance converges
independently, not atomically across a fleet). That is a materially different problem
from standalone/CI credential provisioning, is out of scope for this ADR, and would
warrant its own design if it becomes a real requirement.

### 4.4 Admin Endpoint for Session Listing and Revocation

Add an authenticated admin endpoint to Credenza for listing and ending a client's live
sessions, usable remotely.

**Not pursued.** It is new network-reachable surface with its own authorization design
(who is an admin, how that is proven, how it is audited), and the need it serves is
met without it: the planned `sessions`/`revoke-sessions` commands (Section 3.9) reach
the store directly from the Credenza host, under privileges an operator there already
has. An endpoint would add only remote access, and would need its own ADR.

### 4.5 One Long-Lived Token per Robot

Raise `MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS` and the robot's
`absolute_session_lifetime_seconds` to months or years, mint once, and give the robot
the resulting token -- the closest analogue of a `webauthn2-manage addrobot` cookie.

**Rejected.** The token still dies with the session store (Section 2.2), and when it
does the robot fails silently as anonymous (Section 3.7). A stolen token stays usable
for as long as the lifetime; disabling the client cannot shorten that, and ending it
early takes an operator on the server host (Section 3.9). Credenza already flags lifetimes over 14 days with a
`token_issued_long_absolute_lifetime` audit event for exactly this reason. Renewal
(Section 3.7) gives the robot indefinite operation without any long-lived token.

### 4.6 Refresh Tokens for `client_credentials`

Issue a refresh token alongside the access token, store the refresh token on the robot
host instead of the client secret, and have the robot exchange it for new access
tokens, on the model of a user's OAuth refresh token.

**Rejected.** A refresh token exists so that a client can keep acting on a grant
without the resource owner logging in again. In `client_credentials` there is no
resource owner and no separate grant: the client's own credential is the authority,
and re-presenting it is already the refresh. For that reason RFC 6749 Section 4.4.3
says a refresh token SHOULD NOT be issued for this grant, and OAuth 2.1 and RFC 9700
(OAuth security best current practice) keep that position. Beyond that:

- **No better at rest.** A refresh token on the robot host is a long-lived bearer
  secret of the same class as the client secret: whoever copies the file can mint
  access tokens until it is revoked.
- **Harder to operate.** RFC 9700 requires refresh tokens held by such clients to be
  rotated on use, with reuse of an old one revoking the chain. The robot would have
  to rewrite its credential file on every refresh; a crash between receiving the new
  token and writing it locks the robot out, and a second copy of the robot or a
  restored backup triggers reuse detection. The client secret is read-only on the
  host, so it can be mounted read-only or served from a secret store.
- **No saving in deriva-py.** deriva-py does not refresh Credenza tokens on the client
  today: `deriva-credenza-auth-utils login` saves only the access token, and device
  sessions are refreshed by Credenza's background worker. Refreshing with a refresh
  token needs the same client code as re-minting (a schedule, a POST to
  `/authn/token`, a header swap).
- **New server surface.** Credenza would have to issue and store refresh tokens for
  SERVICE sessions, accept a refresh grant for them and keep reuse-detection state,
  against no server change for re-minting.

Per-robot revocation does not need a refresh token either: each robot is its own
client, so `disable` or `secret` (Section 3.8) already targets exactly one robot.

If a stored shared secret is itself the concern, the remedy is client authentication
that never sends a reusable secret: `private_key_jwt` (RFC 7523), where the robot signs
a short-lived assertion and Credenza holds only the public key; mutual TLS (RFC 8705);
or workload identity, which the existing `aws_presigned` adapter already provides for
robots running in AWS. Each replaces only the authentication step of the Section 3.7
renewal loop and is out of scope for this ADR.

---

## 5. Security Considerations

### 5.1 Registry File Is Trusted Configuration

`client_registry.json` is already trusted, admin-controlled configuration -- the same
file that defines every other registered client, including production ones. Nothing
about this ADR changes that trust model; it only adds a CLI for editing it, usable for
any client, not only disposable test ones. A standalone/dev/CI deployment should keep
its own registry file scoped to that deployment, not merged into a production
registry.

### 5.2 Secrets at Rest and in Transit

Consistent with existing `client_secret` adapter handling: only bcrypt hashes are
persisted in the registry, plaintext is displayed at most once (never, for
`add-robot` and targeted `secret`; Section 3.3) and never re-derivable from the stored
hash. The `mint` subcommand accepts a secret via `--secret-file`, inline
`--secret`, or an interactive `getpass` prompt -- inline `--secret` is documented as
leaking into shell history and is provided for scripted CI use where that risk is
already accepted (e.g. a secret injected from a CI secret store into an ephemeral
shell).

Under Section 3.7 a robot's host holds the plaintext client secret instead of a
session token. That is the same exposure as a webauthn2 robot's long-lived cookie, but
the secret never goes to ermrest or hatrac (only to `/authn/token`), can be rotated
with `credenza-manage secret` without touching other clients, and the tokens it yields
are short-lived.

By default the secret sits inline in the deriva-py credential file. That file is
already mode 0600 and already holds bearer secrets, so this adds no new class of
exposure. One difference is worth stating: a leaked copy of the file (a backup, a copy
on a laptop, a pasted excerpt) stays useful until the secret is rotated, not only
until a token in it expires. Operators who keep the file in backups or images should
prefer `--secret-file`, which also suits secrets delivered by a secret store. The
renewal itself never writes the file (tokens stay in memory), so the secret is only
ever read on the robot host.

### 5.3 No New Runtime Surface

Because this is a client-side/config-editing tool and a real HTTP client of the
existing `client_credentials` grant, it introduces no new endpoint, no new
authentication path, and no new fail-open/fail-closed decision inside the running
Credenza server. The deriva-py renewal (Section 6.3) is likewise client-side: it calls
the existing `/authn/token` and `/authn/revoke` endpoints. The security posture of a
deployment is unaffected by whether `credenza-manage` exists; it is affected only by
which clients an operator chooses to add to `client_registry.json`, exactly as today.
Installing it via `script-files` (Section 3.1) changes nothing about that boundary --
it only puts the same script on `PATH` instead of requiring an explicit path to run
it.

The planned `sessions`/`revoke-sessions` commands (Section 3.9) are the exception
within `credenza-manage`: they read the server's configuration and open its session
store directly, so they need the server's store credentials and encryption key. They
still add no network surface -- they work only for someone already able to read the
server's configuration on its host -- but their file permissions and the account they
run as matter in a way the registry-only commands' do not.

---

## 6. Implementation Sketch

Affected files (Credenza):

- `bin/credenza-manage` -- new script (see Section 3 for subcommands)
- `pyproject.toml` -- add `[tool.setuptools] script-files = ["bin/credenza-manage"]`
- `credenza/rest/helpers.py` -- new `get_client_registry(app)` accessor (Section 3.5)
- `credenza/rest/token.py`, `authorize.py`, `introspect.py`, `device.py`,
  `consent.py`, `login.py` -- swap the 9 direct `current_app.config["CLIENT_REGISTRY"]`
  reads for `get_client_registry(current_app)`
- `config/credenza.sample.json` -- document `CLIENT_REGISTRY_RELOAD_INTERVAL` (default
  `0`)

New dependencies: none (`bcrypt` and `requests` are already core dependencies).

deriva-py changes are listed in Section 6.3.

Phasing: the initial delivery is everything except Section 3.9. The planned
`sessions`, `revoke-sessions` and `disable --revoke-sessions` follow as a second
phase in the same `bin/credenza-manage`, with no further server change; their
verification and tests are listed below, marked as planned.

### 6.1 End-to-End Verification

Against a local dev Credenza instance (`ENABLE_LEGACY_API=True`, memory/sqlite
backend, `CLIENT_REGISTRY_RELOAD_INTERVAL=1`):

1. `credenza-manage add-client test-admin --claims '{"roles":["admin"]}'` -- capture
   the printed secret; confirm `list` shows `created_at` and `secret_rotated_at`.
2. Wait at least 1 second (Section 3.5), then `credenza-manage mint test-admin
   localhost:PORT --token-url <dev token URL> --secret <secret>` -- confirm the token
   prints to stdout; repeat with `--deriva-cred alice.cred` (expect a
   `bearer-token` entry with `auth_type: "service"`), with `--deriva-cred alice.cred
   --cookie` (expect a `cookie` entry), and with `--cookiejar alice.jar`, inspecting
   each file against its expected shape.
3. A plain `curl -b alice.jar`/`requests` call to `PUT
   /session?resource=urn:deriva:rest:service:all` confirms the legacy
   `client`/`attributes` response shows `roles: ["admin"]` -- indistinguishable in
   shape from a real login. Repeat with `Authorization: Bearer <token>`.
4. `credenza-manage disable test-admin`; wait 1 second; confirm `mint` now fails and
   the token from step 2 still works. `enable` it and confirm `mint` succeeds again.
5. `credenza-manage del-client test-admin`; wait 1 second; confirm `mint` fails, that
   `list` no longer shows it, and the file still loads cleanly through
   `load_client_registry()`.
6. With `CLIENT_REGISTRY_RELOAD_INTERVAL=0` (default), repeat step 1 and confirm `mint`
   fails until the server is restarted -- confirms the opt-in default-off behavior is
   unchanged from today.
7. After `pip install -e .`, confirm `credenza-manage` is on `PATH` and runnable
   without an explicit `bin/` path prefix.
8. `credenza-manage add-robot robot-test localhost:PORT --token-url <dev token URL>
   --deriva-cred robot.cred --check` -- confirm the check prints the robot's identity,
   that `robot.cred` holds a `client-credentials` entry with the secret inline and
   mode 0600, and that `list` shows the robot's idle TTL equal to its absolute
   lifetime. Repeat with `--secret-file robot.secret` and confirm the entry names
   the file instead. Repeat with `--export robot.bundle` and confirm only the bundle is
   written.
9. `credenza-manage secret robot-test random --deriva-cred robot.cred` -- confirm the
   entry's secret changed, nothing was printed, and a `--check`-style mint with the
   new secret succeeds after the reload interval.
10. (Planned, Section 3.9; SQLite backend.) Mint two tokens for `robot-test`;
    `credenza-manage sessions robot-test` lists both with their ages.
    `credenza-manage disable robot-test --revoke-sessions` -- confirm both tokens now
    fail `GET /session` and `sessions` lists none. Against the Memory backend, confirm
    the commands refuse with a clear message.

### 6.2 Unit Test Coverage

`credenza-manage` writes to `client_registry.json` (an operator may not immediately
double-check) and performs security-relevant operations (secret hashing,
validation-gated writes), so its JSON-manipulation and hashing logic gets unit test
coverage (e.g. `test/test_credenza_manage.py`) despite living outside the `credenza`
package's normal import path. That includes the robot side: `add-robot` and `secret`
writing the deriva-py credential file (merge without disturbing other entries or
keys, mode 0600 on create, inline versus `client_secret_file`), the secret file, and
the `--export` bundle, and never printing the secret. When Section 3.9 is
implemented: session selection by client (only SERVICE sessions whose `sub` matches),
deletion through `delete_session()`, and refusal on the Memory backend.

### 6.3 deriva-py Changes

What already works, with no change:

- **Bearer-token credential files.** `get_credential()` returns the host's entry from
  the credential file, and `DerivaBinding.set_credentials()` installs `bearer-token` as
  an `Authorization: Bearer` header, preferring it over `cookie`
  (`deriva_binding.py:215-227`). A file written by `credenza-manage mint
  --deriva-cred` works with every existing `DerivaBinding` client.
- **One-shot service tokens.** `deriva-credenza-auth-utils service-login
  --auth-method client_secret_basic --client-id ... --client-secret ...`
  (`credenza_auth_utils.py:315-358`) already runs `client_credentials` against
  `/authn/token` and saves the token in the same shape as `mint --deriva-cred`.

What is missing is renewal (Section 3.7). The changes:

1. **Factor out the token request.** Move the POST in
   `CredenzaAuthUtil.service_login()` into a function that returns the token response
   without saving it, so `service_login()` and the renewing credential below share it,
   including the existing `ConfidentialClient` adapters (`client_secret_basic`,
   `client_secret_post`, `aws_presigned`).
2. **Add a renewing credential.** A `requests.auth.AuthBase` subclass (e.g.
   `CredenzaClientCredentialsAuth`) holding the host, client_id, auth method, where
   the secret lives, and the requested resources and scope. On each request it mints
   a token if it has none or 80% of `expires_in` has elapsed, sets the
   `Authorization` header, and revokes the token it replaced (authenticating with the
   same `ConfidentialClient` adapter, since Credenza's `/revoke` requires confidential
   clients to authenticate). It reads the secret
   afresh -- from the credential file or the secret file -- on every mint and never
   caches it, so a rotation (`credenza-manage secret`) takes effect at the next
   renewal without a restart. If a scheduled mint fails it keeps the current token
   and retries shortly (Section 3.7, step 5). A response hook re-mints once and
   resends on a 401. A lock serializes renewal, since one binding's
   `requests.Session` can be used from several threads (e.g. hatrac chunked uploads).
   Tokens are kept in memory only; the credential file is never written.
3. **A credential-file entry that selects it.** A new key in the host's entry:

   ```json
   {
     "ermrest.example.org": {
       "client-credentials": {
         "client_id": "robot-foo",
         "auth_method": "client_secret_basic",
         "client_secret": "<secret>",
         "resource": ["urn:deriva:rest:service:all"]
       }
     }
   }
   ```

   The secret is either inline (`client_secret`, the default `add-robot` writes) or
   referenced by path (`client_secret_file`, e.g. `"/run/secrets/robot-foo"`);
   exactly one must be present. An optional `token_url` overrides the default
   `https://<host>/authn/token`. `set_credentials()` gains a branch, checked before
   `bearer-token` and `cookie`, that installs the renewing credential as
   `self._session.auth`. `set_credentials()` receives only the entry, not the file it
   came from, so `get_credential()` adds the credential file's path to the returned
   `client-credentials` entry; that is how the renewing credential re-reads an inline
   secret after a rotation. (A caller that builds the entry by hand, without a path,
   gets a fixed inline secret, and a rotation then needs a restart.) So an existing
   daemon written as `PollingErmrestCatalog(..., credentials=get_credential(host))`
   gains renewal by changing its credential file, with no code change.
4. **Leave `client-credentials` alone in existing writers.** Today
   `CredenzaAuthUtil.save_credential()` replaces a host's whole entry and `logout`
   removes it (`credenza_auth_utils.py:235-241`). On a robot host, a `login` or
   `service-login` against the same hostname would then erase an inline secret that
   exists nowhere else. Both must touch only `bearer-token`, `cookie` and
   `auth_type`, leaving a `client-credentials` key in place. (The robot keeps its own
   identity regardless, since `client-credentials` takes precedence.)
5. **`install-robot`.** A new `deriva-credenza-auth-utils install-robot <bundle>
   [--secret-file <path>]` subcommand installs a bundle written by `credenza-manage
   add-robot --export` or `secret --export` (Section 3.4): it merges the
   `client-credentials` entry into the credential file (secret inline, or written to
   `--secret-file` with mode 0600 and referenced), then deletes the bundle. This is
   the robot-host half of setting up or rotating a robot on another host.
6. **The renewing credential does not write the bdbag keychain.** Bag tooling
   (`bdbag` fetch, deriva-py downloads, bag materialization) authenticates
   remote-file fetches through the bdbag keychain, and much of it -- a plain `bdbag`
   CLI fetch, for one -- has no way to use the renewing credential. Copying the
   rotating token into the keychain does not work either: the copy is revoked at the
   robot's next renewal (Section 3.7, step 3), often in the middle of a fetch, and
   keeping it current would mean rewriting the keychain on every renewal, racing
   other tools that rewrite it, and the robot host's files no longer being
   read-only. The renewing credential, `install-robot` and `credenza-manage`
   therefore leave the keychain alone.

   A robot account that fetches bags uses the existing path instead:
   `deriva-credenza-auth-utils service-login`, which is unchanged and still copies
   its one-shot token into the keychain unless `--no-bdbag-keychain` is given
   (`credenza_auth_utils.py:354-357`). That token is a separate session from the
   robot's renewing one, so renewal does not revoke it.
7. **Tests** for the renewal schedule, re-reading the secret on each mint, keeping the
   current token when a mint fails, the 401 backstop, revoke-on-replace, the
   `set_credentials()` precedence order, `save_credential()`/`logout` preserving
   `client-credentials`, `install-robot`, and the keychain left untouched by the
   renewing credential and `install-robot`.

Known limitation: a keychain token from `service-login` is not renewed, so
`service-login` must be re-run before the token's lifetime runs out. For a client set
up with `add-robot` that is every 24 hours at the server default (its idle TTL equals
its absolute lifetime). For a client left at the server's 30-minute default idle TTL,
the token also ends after 30 minutes unused, so `service-login` must be re-run before
any fetch after a quiet spell. A fetch that runs longer than the token's remaining
lifetime fails partway.
