# ADR-0010: M2M Client Credential Provisioning CLI (`credenza-manage`)

## 1. Status

**Accepted**
Decision Date: 2026-09-01
Accepted: 2026-12-02 (implemented)

### Review History

| Date       | Status   | Notes                                                                                                                       |
|------------|----------|-----------------------------------------------------------------------------------------------------------------------------|
| 2026-09-01 | Proposed | Initial draft                                                                                                               |
| 2026-12-01 | Proposed | Revised after review: durable robot daemons (Section 3.7), audit/revocation without an admin endpoint (Section 3.8), bearer-token default, deriva-py changes (Section 6.3), refresh tokens rejected (Section 4.6), `add-robot` one-step robot setup with secret inline in the deriva-py credential file by default and the server's default absolute lifetime (Sections 3.4, 3.7), bdbag keychain left to `service-login` with its 24 h limit noted (Section 6.3), planned server-host session listing/revocation without an admin endpoint (Section 3.9), `addrobot` reframed as the robot-daemon tool rather than a testing tool, `add-robot` idle TTL defaults to the absolute lifetime so robot sessions last 24 h regardless of activity (Sections 2.1, 3.7) |
| 2026-12-02 | Accepted | Implemented; revised to describe the design as built: grouped commands, full registry editor, robot configuration in its own client-credentials file, the server changes in Section 5.3, and the verification run in Section 6.1 |
| 2026-12-02 | Accepted | Server-host session commands implemented (Section 3.9), selecting by client, identity or session id; local deletion only |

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
  deterministic: `urn:credenza:client:auth:client_secret:<client_id>`, the client_id
  qualified by its adapter (`client_secret.py`). In legacy mode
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
    returned at issuance. The grant clamps it to the absolute lifetime, so
    `expires_in` never promises more than the session can live (Section 5.3).
  - **Absolute lifetime** -- `absolute_session_lifetime_seconds`, default 86400 s,
    clamped by the server-wide `MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS` (default
    86400 s, `token.py`). The ceiling can be raised with no upper limit; lifetimes
    above `LONG_ABSOLUTE_LIFETIME_AUDIT_THRESHOLD_SECONDS` (14 days) are audited, not
    refused (both settings are in `docs/configuration.md`). When the absolute lifetime
    is reached, `get_active_session_by_session_key()` deletes the session outright
    (`session_store.py` `enforce_absolute_cap()`).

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

This ADR adds a single CLI, `credenza-manage`, to close the first two gaps as a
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
deriva-py; `credenza-manage robot add` sets up both sides in one command. No admin
endpoint is added to Credenza.

### 3.1 Location, Packaging, and Style

The tool is the module `credenza/manage.py`, installed as the `credenza-manage`
command through `[project.scripts]` (`credenza-manage = "credenza.manage:main"`) and
runnable as `python -m credenza.manage`. `pip install .` (or `-e .`, the repo's dev
install step) puts it on `PATH`.

`credenza-manage` is built on Python's stdlib `argparse`, with commands grouped by
noun, `credenza-manage <group> <action>` (`client`, `robot`, `token`, `secret`; Section
3.4), through nested `add_subparsers()` -- the pattern deriva-py's own
`credenza_auth_utils.py`/`CredenzaAuthUtilCLI` uses. Grouping keeps the many client
operations together, apart from the `session` commands (Section 3.9).

Output follows one rule: stdout carries only a command's result (a printed secret,
a token, a listing, the session JSON from a robot check), so it can be captured;
status, warnings and errors are logged to stderr. `--debug` adds step-by-step logging
from `credenza.manage`, Credenza and urllib3, and never logs secret or token values.

The credential-minting subcommand (Section 3.4) performs a real HTTP
`client_credentials` POST via `requests`, exactly what a real client would send -- it
never fakes the grant path in-process, so it exercises the same adapter authentication
and resource validation a real consumer would hit, and surfaces resource-binding
misconfiguration (Section 2.2) at provisioning time rather than at first real use.

`credenza-manage` imports Credenza internals directly where server-fidelity matters:
`credenza.api.auth.client.client_registry.load_client_registry` (validation),
`credenza.api.common.grant_type.GrantType` (canonical grant-type strings), the
registered client authentication adapters (`list_adapters()`), and `bcrypt` (already a
core dependency). It does not depend on deriva-py; the few deriva-py file paths and
shapes it writes are spelled out in the module.

It reads Credenza's configuration the way the server does, through the shared
`credenza/env_config.py` (the process environment, over the first `credenza.env`
found, over the server defaults). That gives it the registry path
(`CREDENZA_CLIENT_REGISTRY_FILE`), the registry reload interval, the session cookie name
(`CREDENZA_COOKIE_NAME`, else `webauthn` in legacy mode, else `credenza`), the
absolute-lifetime ceiling and the default resource (`CREDENZA_LEGACY_DEFAULT_RESOURCE`).
Run as the server is run, its defaults match the server's; elsewhere `--registry` and
`--cookie-name` say what it cannot see. A fixed default would get these wrong
silently: a cookie under the wrong name, for one, makes the server treat the request
as anonymous.

### 3.2 Registry File Handling

The CLI edits the **raw JSON document** (`{"version": ..., "clients": {...}}`) directly
with `json.load`/`json.dump`, changing only the fields a given subcommand touches. It
does not build entries by constructing `ClientRecord` objects and serializing them
back: `load_client_registry()` fills in defaults, normalizes list fields, and attaches
a computed `fingerprint`, so round-tripping through it would rewrite an operator's
hand-edited entry rather than preserve it. Content and key order are preserved (not
bytes: the file is written back with 2-space indentation). `load_client_registry()` is
used only to validate, described next.

- Every write goes first to a unique temporary file next to the registry (`mkstemp`,
  mode 0600), which is loaded through the real `load_client_registry()` before it
  replaces the registry. Schema violations (e.g. `default_resources` not a subset of
  `allowed_resources`, enforced in `ClientRecord.__post_init__`) are caught by the
  server's own validation, and a rejected write leaves the registry untouched; the
  temporary file is removed on any failure.
- The validated file replaces the registry with `os.replace()`, so the server never
  sees a partial file. `<registry>.bak` keeps the previous content for manual recovery.
  The registry's mode, and as root its owner, carry over; a new registry gets the
  umask's mode; a symlinked registry is written through to its target.
- A read-modify-write holds an exclusive lock on the sidecar `<registry>.lock`
  (`fcntl.flock`), so two concurrent runs cannot lose each other's change. The lock
  is on a sidecar because the registry itself is replaced, not rewritten. It is
  POSIX only; Credenza does not run on Windows.
- The CLI records operator-metadata fields on the entries it touches: `created_at`
  (set by `client add` and `robot add`), `secret_rotated_at` (set when a secret is
  created or rotated, for clients that have one), both ISO 8601 UTC.
  `load_client_registry()` reads only the keys
  it knows and ignores the rest, so these fields need no server change and do not
  enter the client fingerprint. Entries created by hand simply lack them.

### 3.3 Secret Handling

The client secret is a machine credential, like an API key or an SSH private key: it
authenticates the client application itself, is never typed by a person, and is meant
to be held by the client's host (its mode-0600 deriva-py client-credentials file, a separate
mode-0600 secret file, or a secret store; Section 3.7). It is not a
user password, and webauthn2's user/password model is only the vocabulary this CLI
borrows, not the security model it follows.

- Secrets are generated with `secrets.token_urlsafe(32)` when not supplied, the same
  convention already used for session keys (`session_store.py`), and drawn again if
  one starts with `-`, which argparse would take for an option.
- A supplied secret comes from `--secret` (visible in shell history and the process
  list) or `--secret-file`, which always reads a secret. Empty secrets, which would
  authenticate with no password, and secrets over 72 bytes, bcrypt's limit (bcrypt >= 5
  raises; older versions truncate), are refused everywhere.
- Stored as `"bcrypt:" + bcrypt.hashpw(secret.encode(), bcrypt.gensalt()).decode()`,
  matching the `stored.startswith("bcrypt:")` prefix convention
  `verify_secret_candidate()`/`_bcrypt` already expect (`crypto.py`).
- Plaintext secrets are never written to the registry file. `client add`, and
  `client rotate-secret` without a target option, print a generated secret to stdout
  exactly once -- capturing it is the operator's responsibility. `robot add`, and
  `client rotate-secret` with a target option, write the secret straight to where the
  robot reads it and never print it, keeping it out of terminals and shell history.
  The option that writes a secret is `--secret-out`; `--secret-file` only ever reads
  one.
- `secret hash` and `secret generate` produce a hash, or a secret with its hash, for
  registries generated at deploy time from templates, where the CLI does not write the
  registry itself.

The CLI covers every client kind the registry holds: public clients, any registered
adapter (e.g. `aws_presigned`, configured with `--adapter-config`, never with secret
keys), and every field the loader reads (Section 3.4).

### 3.4 Subcommands

Commands are grouped by noun. `--registry PATH` (for the commands that touch the
registry) and `--debug` go before the group or after the action. The operator guide,
`docs/credenza-manage.md`, lists every option; the shape of each command is:

```
credenza-manage client add <client_id> [options]
credenza-manage client update <client_id> [options]
    [--desc <text>] [--realm <realm>]
    [--grant-types g,...]          (client_credentials, device_code, authorization_code,
                                    token_exchange; default: client_credentials, or
                                    device_code with --public)
    [--resources urn,...]          (allowed resources; default: the server's default
                                    resource, urn:deriva:rest:service:all unless
                                    configured)
    [--default-resources urn,...]  (default: the allowed list)
    [--scopes s,...] [--default-scopes s,...]
    [--max-session-ttl <seconds>]  (idle TTL; server default 1800)
    [--absolute-lifetime <seconds>] (hard cap per client_credentials token; must be
                                    >= the idle TTL; default: the server's ceiling)
    [--claims '<json object>']     (additional_claims, e.g. '{"roles":["admin"]}')
    [--redirect-uris u,...] [--token-exchange-targets urn,...]
    [--auth-methods m,...]         (checked against the adapter's supported methods)
    [--require-consent | --no-require-consent] [--consent-display-name <text>]
    [--public | --adapter <name> [--adapter-config '<json>']]
    [--secret <value> | --secret-file <path>]  (default: generate, print once)
    [--disabled]                   (add only)
    [--wait]

    client add creates an entry; client update changes only the options given. A
    default list follows a new allowed list only if it matched the old one.

credenza-manage client delete|enable|disable <client_id> [--wait]
    delete removes the entry. disable and enable set the entry's existing `enabled`
    flag (enable removes the key): a disabled client cannot mint new tokens, and its
    entry, claims and secret hash are kept for re-enabling or audit.

credenza-manage client rotate-secret <client_id> [<new-secret>|random]
    [--secret-file <path>]         (read the new secret from this file)
    [--client-credentials-file <path>] [--secret-out <path>]
    [--export <path> --hostname <host> [--token-url <url>]]
    [--owner <user>] [--wait]

    Rotate a client_secret client's secret; a plaintext secret or explicit hash scheme
    in the entry is replaced by the hash. The old secret stops working as soon as the
    server sees the change (Section 3.5). Without a target option, prints the new
    secret once if generated. With one, writes it where a robot reads it and never
    prints it:
      --client-credentials-file: replace the inline secret of every entry for
                     <client_id> in that deriva-py client-credentials file (Section 6.3)
      --secret-out:  rewrite that secret file
      --export:      write a setup bundle for install-robot on another host
    An entry that reads its secret from a file the command would not update is refused
    before anything changes, since that robot would be left with the old secret. A
    running robot picks up the new secret at its next renewal, with no restart.

credenza-manage client set-field <client_id> <field> <json_value>
credenza-manage client unset-field <client_id> <field>
credenza-manage client set-claim <client_id> <key> <json_value>
credenza-manage client unset-claim <client_id> <key>
    set-field reaches any other field the loader reads, by name, with its JSON type
    checked (the loader's bool()/list() would otherwise silently reinterpret a wrong
    type); never `adapter` or `public`, which change through client update, nor the
    CLI's metadata. set-claim edits one additional_claims key, e.g.
      client set-claim test-admin roles '["admin","curator"]'

credenza-manage client list
    One row per client: client_id, auth (adapter, or public), grants (short names),
    enabled, created_at, secret_rotated_at, idle TTL, absolute lifetime, and the
    additional_claims keys; --long (-l) adds realm and desc. Fields the entry lacks
    print as "-".

credenza-manage client show <client_id>
    The full entry. A secret hash shows as "<hash present>", a plaintext secret as
    "<plaintext secret present>".

credenza-manage secret hash [--secret <value> | --secret-file <path>]
credenza-manage secret generate
    Print the client_secret_hash for a secret, or a new secret and its hash as JSON,
    for registries generated at deploy time.

credenza-manage robot add <client_id> <hostname>
    [--desc <text>] [--realm <realm>] [--resources ...] [--scopes ...] [--claims ...]
    [--absolute-lifetime <seconds>] (default: the server's ceiling)
    [--max-session-ttl <seconds>]   (idle TTL; default: equal to the absolute lifetime;
                                     must not exceed it)
    [--client-credentials-file <path>] (default: ~/.deriva/client-credentials.json of
                                     --owner, or of the current user)
    [--secret-out <path>]           (keep the secret in this file instead of inline)
    [--owner <user>]                (give the files, and directories created for them,
                                     to the daemon's account; needs root)
    [--token-url <url>]             (default: https://<hostname>/authn/token)
    [--check [--check-timeout <seconds>]]
    [--export <path>]               (write a setup bundle instead of local files)
    [--wait]

    Set up a robot daemon (Section 3.7) in one step:
      1. Create the client with robot defaults: allowed_grant_types=
         ["client_credentials"], the client_secret adapter, an idle TTL equal to the
         absolute lifetime (so a session lasts its full lifetime regardless of the
         robot's activity; Section 3.7).
      2. Generate the secret. It is never printed.
      3. Write the robot's entry for <hostname> into the deriva-py client-credentials
         file (Section 6.3), with the secret inline; other hosts in the file are kept.
         With --secret-out, write the secret to that file (mode 0600) and have the
         entry name it instead.
      4. With --owner, give the files it creates, and the directories created for
         them, to that account.

    A client-credentials file of another version is refused before the client is
    registered; if writing the files fails, the client is removed again, so a failed
    run leaves nothing behind.

    The secret goes inline by default: the file is mode 0600 and holds nothing but
    robot configuration, and one file is the simplest setup for a robot on the same
    host as the catalog. --secret-out suits containers and secret stores (Docker and
    Kubernetes secrets, Vault agents), which deliver secrets as mounted files.

    robot add never writes the bdbag keychain (Section 6.3).

    --check verifies the robot end to end: it mints a token from the secret as stored,
    calls GET /authn/session with it, prints the session the robot gets (identity and
    attributes) to stdout, and revokes the token. While the server has not reloaded
    the registry it retries a 401, up to --check-timeout (default: the server's reload
    interval plus a margin, 10 s when that is unknown); when the server configuration
    shows reloading is off, it says at once that the server must be restarted first.

    --export is for a robot on another host, where credenza-manage cannot write files:
    instead of steps 3-4 it writes a bundle ({"version": 1, "hostname", "token_url",
    "client-credentials": entry}, secret inline) to <path> with mode 0600. On the robot
    host, `deriva-credenza-auth-utils --host <hostname> install-robot <path>` (Section
    6.3) installs it and deletes the bundle. Moving the bundle between hosts (scp, a
    secret store) is the operator's responsibility; it carries the secret, as copying
    the secret by hand would. --export cannot be combined with
    --client-credentials-file, --secret-out, --owner or --check.

credenza-manage token mint <client_id> <hostname>
    [--secret <value> | --secret-file <path> | prompt via getpass]
    [--token-url <url>]             (default: https://<hostname>/authn/token)
    [--resource urn:... (repeatable; default: the client's default_resources)]
    [--scope <name> (repeatable)]
    [--ttl <seconds>]               (sent as requested_ttl_seconds; server clamps it)
    [--deriva-cred <path> [--replace]] (also write a deriva-py credential file)
    [--cookiejar <path>]            (also write a Netscape-format cookie file)
    [--cookie-name <name>]          (for --cookiejar; default: the server's, worked out
                                     from its configuration)
    [--owner <user>]

    POSTs a real client_credentials grant to the token URL and prints the access token
    to stdout -- nothing else -- so it can be captured directly
    (TOKEN=$(credenza-manage token mint ...)), exported, or piped, without assuming
    any particular client format. It does not retry: a failure is reported at once with
    the HTTP status and the server's error.

    --deriva-cred writes {hostname: {"bearer-token": <token>, "auth_type": "service"}}
    into <path>, the entry deriva-py's own service-login writes, so deriva-py tooling
    treats the two interchangeably. Other hostnames, and other keys in <hostname>'s
    entry, are kept. The file is rewritten in place under an exclusive lock on the file
    itself, the protocol every deriva-py uses for its credential file (Section 6.3);
    it keeps mode 0600 and its owner, and a new one is created with mode 0600.
    A cookie entry in that file is a person's legacy login, so a minted token is never
    written as one. Nor does --deriva-cred quietly replace a person's login: an entry
    holds one when it has a `cookie`, or a `bearer-token` not marked
    `auth_type: "service"`. In deriva-py's default credential file (the current
    user's, or --owner's) replacing it is refused, before a token is minted and again
    under the lock, unless --replace is given; in any other file it is replaced with a
    warning. The replaced login would be lost, and its session, issued to another
    client, would stay live until it expired. A service token minted earlier is
    replaced quietly.

    --cookiejar writes a Netscape-format cookie file at <path> (domain <hostname>
    without the port, name <cookie-name>, value <token>, the token's real expiry,
    secure only for an https token URL) via the stdlib `http.cookiejar.MozillaCookieJar`,
    directly usable as `curl -b <path>` or loaded into a `requests.Session` -- the
    format the ermrest test-suite workflow in Section 2.1 already juggles multiple
    credential files as. A cookie works only under the server's cookie name; a wrong
    name is not an error, the server just treats the request as anonymous.

    --deriva-cred and --cookiejar are independent and may both be given; neither is
    required, and stdout output happens regardless.
```

The token is an access token only. `client_credentials` never returns a refresh token
(RFC 6749 Section 4.4.3; `token.py` returns `access_token`, `token_type` and
`expires_in`), so a minted token lives within the bounds in Section 2.2 and is then
gone. `token mint` has no "extend existing session" mode: each call is simply a fresh
mint. It works for any registered confidential client, not just fabricated test
identities -- it's the same action an operator would otherwise perform by hand with
`curl` against `/authn/token`.

`token mint` is a one-shot tool for tests, CI and ad hoc use. It is not how a durable
robot stays authenticated; that is Section 3.7.

**Checks.** The CLI checks an entry against what the server will do with it. Where
the command sets the settings involved, a problem is refused; otherwise it is warned
about and the entry left as it is: grant types the token endpoint does not implement,
a public client with `client_credentials`, and a `client_credentials` client with no
allowed resources (the server answers both with a 500). Always only warned about: a
public client with `token_exchange` (the server skips client authentication for it),
`authorization_code` without redirect URIs, `token_exchange` without targets, and a
non-public client with no adapter. Lifetimes are checked only for `client_credentials`
clients, the only ones the server applies them to: an explicit absolute lifetime below
the idle TTL is refused, so the `expires_in` a token response carries is an honest
upper bound on that token's life (the renewal schedule in Section 3.7 depends on
this); one above the server's ceiling is warned about; an idle TTL the server will
shorten gets a note.

**When the server sees a change.** There is no `reload` command (Section 3.5). After a
change, the CLI says when the server sees it ("reloads within N s", or "restart it"),
from `CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL`, when it wrote the registry the server
configuration names. `--wait` on any change waits out that interval plus 0.5 s, so a
script can follow `client add --wait` with `token mint` directly; it is refused when
reloading is off, since then no wait helps. A passed `robot add --check` has already
seen the server use the new entry, so nothing is reported or waited for after it.

### 3.5 Registry Hot-Reload

`app.config["CLIENT_REGISTRY"]` was loaded exactly once, at `create_app()` time
(`credenza/app.py`), and never revisited. Without a reload path, every
`credenza-manage client add`/`rotate-secret`/`set-claim`/`disable` call would be
invisible to a running server until it is restarted -- silently breaking the
scripted-provisioning story this CLI exists for.

**Rejected: a local signal or watched-file trigger.** Better than a network endpoint
(no new network-reachable action, no standing secret), but it still requires PID or
signal-delivery plumbing, and process managers used in real deployments (mod_wsgi,
gunicorn) already reserve `SIGHUP` for their own worker-lifecycle semantics, making a
custom in-app handler for it fragile and deployment-specific to verify.

**Decision: opt-in, interval-bounded check at the point of use, no trigger at all.**
A `get_client_registry(app)` accessor (`credenza/rest/helpers.py`) replaces every
direct `current_app.config["CLIENT_REGISTRY"]` read in `credenza/rest/` (8 call sites
across `token.py`, `authorize.py`, `introspect.py`, `device.py`, `consent.py`,
`login.py`; `app.py`'s startup load stays direct). When
`CLIENT_REGISTRY_RELOAD_INTERVAL` (seconds, default `0`) is nonzero, the accessor
checks the registry file at most once per interval (a monotonic-clock gate,
process-wide, not per request) and reloads it through the real
`load_client_registry()` when it has changed:

```python
def get_client_registry(app) -> ClientRegistry:
    interval = app.config.get("CLIENT_REGISTRY_RELOAD_INTERVAL", 0)
    if not interval:
        return app.config.get("CLIENT_REGISTRY")
    if time.monotonic() - app.config.get("_CLIENT_REGISTRY_CHECKED_AT", 0.0) < interval:
        return app.config.get("CLIENT_REGISTRY")
    if not _client_registry_reload_lock.acquire(blocking=False):
        return app.config.get("CLIENT_REGISTRY")      # another thread is checking
    try:
        now = time.monotonic()
        if now - app.config.get("_CLIENT_REGISTRY_CHECKED_AT", 0.0) < interval:
            return app.config.get("CLIENT_REGISTRY")
        app.config["_CLIENT_REGISTRY_CHECKED_AT"] = now

        path = app.config.get("CLIENT_REGISTRY_FILE", "config/client_registry.json")
        stamp = client_registry_stamp(path)           # (st_mtime_ns, st_size, st_ino, st_ctime_ns)
        if stamp is None or stamp == app.config.get("_CLIENT_REGISTRY_STAMP"):
            return app.config.get("CLIENT_REGISTRY")
        app.config["_CLIENT_REGISTRY_STAMP"] = stamp  # a bad file is reported once
        try:
            reloaded = load_client_registry(path, missing_ok=False)
        except Exception as ex:
            logger.error(...)
            audit_event("client_registry_reload_failed", path=path, error_type=type(ex).__name__)
            return app.config.get("CLIENT_REGISTRY")  # keep serving the last good registry
        app.config["CLIENT_REGISTRY"] = reloaded
        audit_event("client_registry_reloaded", path=path, client_count=len(reloaded.clients))
        return reloaded
    finally:
        _client_registry_reload_lock.release()
```

The stamp is compared for any difference, not for a newer mtime, so restoring an older
`.bak` also reloads. The stamp is recorded before the load, so a file that fails to
load (including one that vanishes between the check and the load) is reported once per
change, not at every interval, and retried when it changes again. The ctime is part of
the stamp so that fixing a file the server could not read (`chmod`, `chown`,
`restorecon`), which leaves its contents and mtime alone, also counts as a change. The
lock is taken
without blocking: while one thread reloads, requests keep the current registry. Since
the reload runs inside a request, both audit events also carry that request's
`client_ip` and `user_agent`. The interval must be a finite, non-negative number;
`NaN`, `Infinity` and booleans are refused at startup.

This closes the gap with no new authorization surface at all, because there is no
separate trigger action to authorize:

- **Default-off, matching this codebase's convention for anything that changes runtime
  behavior automatically** (the same fail-closed-by-default posture as
  `allowed_introspection_resources` and the admin-claim gates elsewhere). Production
  deployments that want "registered clients can't change without a deliberate
  restart" as an implicit control keep exactly that, unchanged.
- **A standalone/CI deployment opts in** with a short interval (e.g. `1` or `2`
  seconds). `credenza-manage client add --wait` waits out the interval, so a script
  can call `token mint` next with no reload command and no endpoint to call --
  reproducing the `webauthn2-manage` CI script's shape (Section 2.1): every
  provisioning step is a plain CLI call, with a short wait replacing what would
  otherwise be a service-restart step.
- **Fails safe on a bad edit.** If a hand-edited or partially-written registry fails
  `load_client_registry()`'s validation, the server logs and audits the failure and
  keeps serving the last-known-good registry rather than breaking every request that
  touches it.
- **No torn reads.** `credenza-manage` replaces the registry atomically with an
  already-validated file (Section 3.2), so a change the server sees is always a
  complete, valid file.
- **Bounded overhead.** At most one `stat()` per `CLIENT_REGISTRY_RELOAD_INTERVAL`
  seconds, process-wide -- not per request.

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

| Step                                    | Mechanism                                                                                                    |
|-----------------------------------------|--------------------------------------------------------------------------------------------------------------|
| 1. Scripted stack setup                 | Unchanged -- existing standalone/Compose provisioning                                                        |
| 2. Provision test accounts + attributes | `credenza-manage client add <persona> --claims '{"roles":["admin"]}'`; `--wait` on the last one (Section 3.5) |
| 3. Provision session, store cred file   | `credenza-manage token mint <persona> <hostname> --deriva-cred <file>` and/or `--cookiejar <file>`           |
| 4. Run client code against cred files   | Unchanged -- deriva-py reads the credential file; curl/python-requests read Netscape-format cookie files       |

A test run is shorter than the default idle TTL and absolute lifetime, so one mint per
persona per run is enough. `docs/credenza-manage.md` has the recipe as a script.

Steps 2 and 3 remain two calls, as they were with webauthn2. Keeping them separate is
intentional and generalizes beyond testing: a client's registry entry (roles,
resources, scopes) is durable, version-controllable policy state meant to be defined
once and reused; minting a credential from an existing entry is a cheap, repeatable
action that shouldn't require re-specifying that policy every time -- true whether the
client is a disposable CI persona or a long-lived production service integration.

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
its mode-0600 deriva-py client-credentials file by default, or in a separate mode-0600
secret file, e.g. one mounted from a secret store -- and runs the `client_credentials`
grant itself. `credenza-manage robot add` (Section 3.4) creates the client and writes
the robot's side of this in one command. The renewal works as follows:

1. Mint a token at startup.
2. Mint a replacement when 80% of the current token's `expires_in` has elapsed,
   whether or not the token has been used. Each mint starts a new session, so both the
   idle TTL and the absolute lifetime start over; the daemon never presents a token
   near either bound, whatever those bounds are set to. `expires_in` is always a safe
   basis for the schedule: the CLI keeps the absolute lifetime at or above the idle
   TTL (Section 3.4), and the server clamps the idle TTL, and so `expires_in`, to the
   absolute lifetime for an entry edited by hand (Section 5.3).
3. After switching to the new token, revoke the old one through `/authn/revoke`
   (RFC 7009), authenticating as the robot, so the daemon leaves at most one live
   session behind -- the same pattern `deriva-credenza-auth-utils login` uses for a
   replaced token. Credenza lets only the client a session was issued to revoke it
   (Section 5.3).
4. As a backstop for a token lost early (session-store flush, Credenza restart on a
   Memory backend), re-mint once and resend on a 401 response, when the request body
   can be sent again (not a streamed upload; the next request gets the new token).
5. If a scheduled renewal fails -- Credenza unreachable, or a just-rotated secret the
   server has not loaded yet -- keep using the current token and retry after
   min(60 s, half its remaining life). At that point the token still has at least a
   fifth of its `expires_in` left, so a brief outage or a rotation in progress costs
   the daemon nothing. Each failure is logged as an error, so a robot whose client has
   been disabled, or whose secret was rotated without updating its copy, is visible
   before its current token runs out.
6. With no usable token (none yet, or expired), a failed attempt is retried no sooner
   than 60 s later, and requests in between fail at once with the same error without
   contacting Credenza. A busy robot whose client is disabled therefore does not send
   one failing token request per request.

This needs no new Credenza code and no refresh tokens: re-running `client_credentials`
is the standard OAuth equivalent of refreshing for a confidential client. With
`robot add`'s defaults the cost is one `/authn/token` POST per robot about every 19
hours (80% of 24 hours). The renewal logic lives in deriva-py, so every
`DerivaBinding`-based daemon (`ErmrestCatalog`, `PollingErmrestCatalog`, `HatracStore`)
gets it by adding a client-credentials file entry, not by changing its code (Section
6.3).

`robot add` gives a robot the server's ceiling as its absolute lifetime
(`MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS`, 24 hours unless raised), so robots renew as
seldom as the server allows, and sets the idle TTL equal to it. A robot's session
therefore lasts exactly its absolute lifetime, regardless of the robot's activity; the
server's 30-minute default idle TTL, which suits interactive use, plays no part.
`expires_in` then reports the full lifetime, so at the default the robot renews about
every 19 hours and has about 5 hours of margin (step 5) for an outage or a rotation in
progress. A deployment that wants shorter sessions passes `--absolute-lifetime`: a
robot's session lasts whatever value is given, and the idle TTL follows it.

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
registry level, plus the server-host session commands (Section 3.9):

- **Audit.** `client list` and `client show` read the registry. They show which
  clients exist, whether each is enabled, its claims and lifetimes, and -- for entries
  the CLI created -- when it was created and when its secret was last rotated (Section
  3.2).
- **Revocation.** `client disable`, `client rotate-secret` and `client delete` each
  stop the client from minting new tokens once the server sees the change (Section
  3.5). A robot following Section 3.7 can then no longer renew: it keeps working on its
  current token until that token reaches its absolute lifetime (at most 24 hours at the
  server default), logging each failed renewal, and then stops (verified in Section
  6.1).
- **Tokens already issued** stay valid until they reach their idle TTL or absolute
  lifetime. The bound is the client's absolute lifetime, 24 hours at the server
  default. A token's own holder can end it at any time through `/authn/revoke`. Ending
  them sooner from the operator side is `session revoke` (Section 3.9).
- **Last use** is not recorded in the registry. Each issuance is in the audit log as
  a `token_issued` event carrying the `client_id`, and sliding use shows up as
  `session_updated` events for the same `session_id`. `credenza-manage` does not read
  the audit log. The `session list` command (Section 3.9) shows the age and
  last activity of a client's live sessions; for anything older, the audit log is the
  record.

### 3.9 Session Listing and Revocation from the Server Host

Operator-side revocation of live sessions needs no admin endpoint. An operator logged
into the Credenza host, able to read its configuration, already has full access to
the session store; a CLI command that uses that access adds convenience, not
privilege. The commands select sessions in one of three ways:

- `--client <client_id>`: the sessions issued to a registered client, of any type --
  a robot's `client_credentials` sessions, device logins through a public client,
  sessions an intermediary derived by token exchange.
- `--identity <identity>`: one subject's sessions of every type -- a person's browser
  logins, device logins and the sessions derived from them. The identity is the one the
  audit log records and resource servers see, `<iss>/<sub>` (a bare `sub` for a
  service), worked out with the realm's claim map from the server's IdP profiles, as
  the server works it out. This is the operator's kill switch for a person: a
  compromised account, or a change to their authorization (a role removed, an access
  request no longer approved) that open sessions would otherwise keep until they end.
- `--session <session_id> ...`: exactly the sessions named, e.g. from the audit log.

and act on them:

- `credenza-manage session list` lists the selected live sessions, oldest first:
  session id, type, identity, the client it was issued to, `created_at` (and age),
  `updated_at` (as time since last activity), idle expiry and absolute expiry. This
  answers "how old is this robot's session, and when did it last do anything", and
  shows what a revoke would end.
- `credenza-manage session revoke` ends them.
- `credenza-manage client disable <client_id> --revoke-sessions` does both halves of
  revoking a robot in one step. `session revoke` alone does not stop a robot: its
  next renewal, or its 401 backstop (Section 3.7), mints a fresh token. It must follow
  `client disable` or a secret rotation. Likewise, ending a person's sessions does not
  stop them signing in again; keeping them out is the IdP's or the authorization
  data's job.

Only Credenza's session ends. When the server ends a browser or device session (a
logout, `/revoke`) it also revokes the upstream IdP tokens the session held, which
needs the realm's OIDC client inside the server. The CLI deletes the local session
only: those upstream tokens (a Globus refresh token, say; RAS profiles skip upstream
revocation anyway) stay valid at the IdP until they expire, though nothing in Credenza
refers to them any more. The command says so, and each audit event records
`upstream_tokens_revoked: false`.

How they work:

1. Load the server's configuration through `env_config.read_env_config()` (Section
   3.1) and build the `SessionStore` with the same code the server uses
   (`credenza/api/session/storage/factory.py`: backend, store credentials, and the
   session encryption key when sessions are encrypted), so sessions are read and
   deleted exactly as the server does it.
2. Walk `list_session_ids()` (or read the sessions named), read each session, and keep
   those the selector matches and that are within their absolute lifetime. A session's
   client is `SessionData.issued_to_client()` (`ISSUED_TO_CLIENT`, Section 5.3, or
   `auth_context.client_id` for sessions that predate it); its identity is
   `audit_identity()` with the realm's claim map.
3. For `session revoke`, delete each with `delete_session()`, which also removes both
   key mappings, and emit a `session_revoked_by_operator` audit event per session,
   naming the session's type, client and identity, the selector, and the account that
   ran the command. A `PUT /session` or a device-session refresh already under way when
   a session is deleted can write it back (`update_session()` checks the key mapping,
   then writes), so the command reads each revoked session again and deletes any that
   came back.
4. `client disable --revoke-sessions` disables the client, waits until the server has
   reloaded the registry (the reload interval plus a margin, as `--wait` does), and
   only then revokes, so the client cannot mint a replacement in between. When the tool
   cannot know when the server sees the disable -- the registry is not the one the
   server configuration names, or the server does not reload it -- the command is
   refused before anything changes, and the operator disables, waits or restarts, and
   runs `session revoke`.

Sessions are read with `SessionStore.read_session_data()`, which never deletes. The
server's own read deletes a record it cannot decrypt or parse, since it can never use
it; with a configuration that is not the server's (a wrong encryption key), that would
make the CLI delete every session it looked at. A record the CLI cannot read is
skipped and counted; when none can be read, the configuration is taken to be wrong and
nothing is changed.

Audit events go where the server sends them: the CLI sets up the server's audit logger
from the same configuration, so with `AUDIT_USE_SYSLOG` on a host with syslog they
join the server's audit log (LOCAL1, `credenza-audit`), and otherwise they are written
to the CLI's stderr.

Limits:

- **Shared backends only.** Redis/Valkey, PostgreSQL and SQLite are reachable from a
  second process. The Memory backend lives inside the server process and is refused;
  there, only a restart ends sessions, and it ends all of them. Memory is a dev/CI
  backend, so this is acceptable. A SQLite database file that does not exist where the
  command runs is refused rather than created.
- **Up to 60 s to take effect.** `ClientSessionCachedProxy` caches a session for 60 s,
  so ermrest and hatrac may honor a deleted session that long.
- **A full scan.** Every session is read to find the client's; on PostgreSQL that is
  the known inefficient key scan. Fine for an occasional operator action, not for a
  scripted loop.
- **Server privileges.** The commands need the server's configuration and store
  credentials, so they run as the Credenza service account on the Credenza host (a
  PostgreSQL store with peer authentication admits no other account, root included) --
  the privilege level revocation should require. Unlike the rest of
  `credenza-manage`, they touch the session store, not only the registry file
  (Section 5.3).

---

## 4. Alternatives Considered

### 4.1 In-Process Session Minting (Bypass HTTP)

Have the CLI import `SessionStore` and call `create_session()` directly, skipping the
HTTP round-trip and adapter authentication.

**Rejected.** This would not exercise the actual grant/adapter/resource-validation code
a real client goes through, making the tool less faithful to what a real consumer
experiences and more likely to drift from server behavior over time. `token mint`
performs a genuine HTTP POST for the same reason `credenza-device-helper` always does.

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
met without it: the `session list`/`session revoke` commands (Section 3.9) reach
the store directly from the Credenza host, under privileges an operator there already
has. An endpoint would add only remote access, and would need its own ADR.

### 4.5 One Long-Lived Token per Robot

Raise `MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS` and the robot's
`absolute_session_lifetime_seconds` to months or years, mint once, and give the robot
the resulting token -- the closest analogue of a `webauthn2-manage addrobot` cookie.

**Rejected.** The token still dies with the session store (Section 2.2), and when it
does the robot fails silently as anonymous (Section 3.7). A stolen token stays usable
for as long as the lifetime; disabling the client cannot shorten that, and ending it
early takes an operator on the server host (Section 3.9). Credenza already flags
lifetimes over 14 days with a `token_issued_long_absolute_lifetime` audit event for
exactly this reason. Renewal (Section 3.7) gives the robot indefinite operation without
any long-lived token.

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
client, so `client disable` or `client rotate-secret` (Section 3.8) already targets
exactly one robot.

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
`robot add` and targeted `client rotate-secret`; Section 3.3) and never re-derivable
from the stored hash. `token mint` accepts a secret via `--secret-file`, inline
`--secret`, or an interactive `getpass` prompt -- inline `--secret` is documented as
leaking into shell history and is provided for scripted CI use where that risk is
already accepted (e.g. a secret injected from a CI secret store into an ephemeral
shell).

Under Section 3.7 a robot's host holds the plaintext client secret instead of a
session token. That is the same exposure as a webauthn2 robot's long-lived cookie, but
the secret never goes to ermrest or hatrac (only to `/authn/token` and
`/authn/revoke`), can be rotated with `credenza-manage client rotate-secret` without
touching other clients, and the tokens it yields are short-lived.

By default the secret sits inline in the deriva-py client-credentials file, mode 0600,
the same protection as the credential file that holds bearer tokens. One difference is
worth stating: a leaked copy of the file (a backup, a copy on a laptop, a pasted
excerpt) stays useful until the secret is rotated, not only until a token in it
expires. Operators who keep the file in backups or images should prefer
`--secret-out`, which also suits secrets delivered by a secret store. The renewal
itself never writes the file (tokens stay in memory), so the secret is only ever read
on the robot host. Keeping robot configuration out of the token store also means the
tools that rewrite `credential.json` whole -- older deriva-py versions and others --
cannot erase a robot's only copy of its secret (Section 6.3).

### 5.3 Runtime Surface

`credenza-manage` is a config-editing tool and a real HTTP client of the existing
`client_credentials` grant: it adds no endpoint and no authentication path. The
deriva-py renewal (Section 6.3) is likewise client-side: it calls the existing
`/authn/token` and `/authn/revoke` endpoints. The security posture of a deployment is
unaffected by whether `credenza-manage` is installed; it is affected only by which
clients an operator chooses to add to `client_registry.json`, exactly as before.

The server itself did change, in separate commits, and each change is a decision
inside the running server:

- **Registry reload** (Section 3.5): opt-in, off by default.
- **Idle TTL clamped to the absolute lifetime.** The `client_credentials` grant clamps
  the idle TTL, and so `expires_in`, to the client's ceiling-clamped absolute lifetime
  (recording `ttl_clamped_to_absolute`), so a token response never promises more than
  the session can live, even for an entry edited by hand (Section 3.7, step 2).
- **`/introspect` refuses public and unregistered clients** (RFC 7662 Section 2.1).
- **`/revoke` lets only the issuing client revoke a session that records one** (RFC
  7009 Section 2.1). Sessions record the client they were issued to
  (`ISSUED_TO_CLIENT`); `client_credentials` sessions created before that are checked
  through their `auth_context.client_id`. A public caller that is not the issuer gets a
  401. deriva-py's `login` therefore leaves a replaced `service-login` token to expire
  (Section 6.3).
- **`credenza/env_config.py`** holds the configuration loading the server and the CLI
  share (Section 3.1), with no change to what the server reads.

The `session` commands (Section 3.9) are the exception within
`credenza-manage`: they read the server's configuration and open its session store
directly, so they need the server's store credentials and encryption key. They still
add no network surface -- they work only for someone already able to read the server's
configuration on its host -- but their file permissions and the account they run as
matter in a way the registry-only commands' do not.

---

## 6. Implementation

Credenza:

- `credenza/manage.py` -- the CLI (Section 3), installed as `credenza-manage` through
  `[project.scripts]` in `pyproject.toml`; setuptools package discovery excludes `test`.
- `credenza/env_config.py` -- configuration loading shared by the server and the CLI
  (Section 3.1).
- `credenza/rest/helpers.py` -- `get_client_registry(app)` and the reload stamp
  (Section 3.5); the 8 direct `CLIENT_REGISTRY` reads in `credenza/rest/` use it.
- `credenza/rest/token.py`, `credenza/rest/introspect.py`,
  `credenza/api/session/storage/session_store.py` -- the server changes in Section 5.3.
- `credenza/api/session/storage/factory.py` -- the session store setup, moved out of
  `create_app()` and shared with the session commands (Section 3.9); `session_store.py`
  gains `read_session_data()`, a read that never deletes, and
  `SessionData.issued_to_client()`, which `/revoke` uses too.
- `docs/configuration.md` -- `CLIENT_REGISTRY_RELOAD_INTERVAL` (default `0`), the
  absolute-lifetime ceiling and its audit threshold.
- `docs/credenza-manage.md` -- the operator guide: every command and option, the CI
  recipe, robot setup and rotation, and ending a client's sessions.

New dependencies: none (`bcrypt` and `requests` are already core dependencies). The
CLI's locks use `fcntl`, POSIX only, rather than adding portalocker.

deriva-py changes are listed in Section 6.3.

### 6.1 End-to-End Verification

Run against a local dev Credenza (`python -m credenza.app`; `ENABLE_LEGACY_API=True`,
SQLite backend, `CLIENT_REGISTRY_RELOAD_INTERVAL=1`), with every step passing:

1. `credenza-manage client add test-admin --claims '{"roles":["admin"]}' --wait` --
   the secret is printed; `client list` and `client show` show `created_at` and
   `secret_rotated_at`.
2. `credenza-manage token mint test-admin localhost:PORT --token-url <dev token URL>
   --secret-file <secret>` prints the token alone; with `--deriva-cred alice.cred` the
   file holds a `bearer-token` entry with `auth_type: "service"`, mode 0600; with
   `--cookiejar alice.jar` the jar holds a cookie under the server's name for the host
   without its port, with the token's expiry, not `secure` on http.
3. `PUT /session?resource=urn:deriva:rest:service:all` with `curl -b alice.jar`, and
   again with `Authorization: Bearer <token>`, returns the legacy
   `client`/`attributes` response with `admin` among the attributes --
   indistinguishable in shape from a real login.
4. `credenza-manage client disable test-admin --wait`: `token mint` fails (401) and the
   token from step 2 still works. `client enable` and `token mint` succeeds again.
5. `credenza-manage client delete test-admin --wait`: `token mint` fails, `client list`
   no longer shows it, and the file loads cleanly through `load_client_registry()`.
6. With `CLIENT_REGISTRY_RELOAD_INTERVAL=0` (the default), `client add` notes that the
   server must be restarted, `--wait` is refused, and `token mint` fails until the
   server is restarted and succeeds after -- the opt-in default-off behavior is
   unchanged.
7. After `pip install -e .`, `credenza-manage` is on `PATH`.
8. `credenza-manage robot add robot-test localhost:PORT --token-url <dev token URL>
   --client-credentials-file robot.cc --check` prints the robot's session; `robot.cc`
   holds the versioned file with the robot's entry, secret inline, mode 0600;
   `client list` shows the robot's idle TTL equal to its absolute lifetime. With
   `--secret-out robot.secret` the entry names the file instead. With `--export
   robot.bundle` only the bundle is written, and `deriva-credenza-auth-utils --host
   localhost:PORT install-robot robot.bundle --client-credentials-file robot3.cc`
   installs it and deletes it; a `DerivaBinding` built from `robot3.cc` authenticates
   as the robot.
9. `credenza-manage client rotate-secret robot-test --client-credentials-file robot.cc
   --wait` prints nothing and changes the stored secret; a `DerivaBinding` running
   since before the rotation renews with the new secret, and the replaced token's
   session is gone.
10. Robot soak: a `DerivaBinding` from `robot add --absolute-lifetime 60`, one request
    every 4 s for 5.5 minutes. It renewed every 48 s and not in between; every
    replaced token's session was gone; a secret rotation mid-run was picked up at the
    next renewal; after `client disable`, each renewal failed and was logged as an
    error while the current token kept working, requests failed once it expired, and
    after `client enable` the next request minted a token and recovered.
11. Session commands (SQLite backend): three tokens minted for a robot are listed by
    `credenza-manage session list --client` (and by `--identity`, its bare `sub`) with
    their type, identity and ages. `session revoke --session` with the oldest one's id
    ends that token alone (404; the others still 200). `credenza-manage client disable
    --revoke-sessions` waits out the reload, revokes the other two (one audit event
    each), and both tokens then fail `GET /session` (404); minting fails, and `session
    list` shows none. Against the Memory backend the commands refuse with a clear
    message. (Person sessions need a real IdP login; `--identity` across browser, device
    and derived sessions is covered by the unit tests.)

### 6.2 Unit Test Coverage

`credenza-manage` writes to `client_registry.json` (an operator may not immediately
double-check) and performs security-relevant operations (secret hashing,
validation-gated writes), so `test/test_credenza_manage.py` covers it: every command
and refusal, the write path (validation before replace, backup, mode and owner,
symlinks, the lock), the checks in Section 3.4, the server configuration it reads,
reload notes and `--wait`, `--debug` logging over real HTTP without secrets, `token
mint` against the real token endpoint, the login protection, and the robot side
(`robot add` and `client rotate-secret` writing the client-credentials file, the
secret file and the `--export` bundle, never printing the secret, rollback when a
write fails, `--check`). Two tests rebuild registries written by hand (the shipped
sample and a deployed one) field by field through the CLI. The server changes in
Section 5.3 have their own tests. The session commands are tested against a real
SQLite store: selection by client (any type, including sessions that record their
client only in `auth_context`), by identity (a person's browser, device and derived
sessions, with the realm's claim map from the IdP profiles) and by session id;
revocation and its audit events, the upstream-token notice for login sessions, a
session written back during a revoke, an encrypted store, a wrong encryption key
(refused, nothing deleted), an unreadable record (skipped), the Memory backend and a
missing SQLite file (refused), and `client disable --revoke-sessions` (revoked after
the reload wait; refused before any change when the tool cannot know the server sees
the disable).

### 6.3 deriva-py Changes

What already worked, with no change:

- **Bearer-token credential files.** `get_credential()` returns the host's entry from
  the credential file, and `DerivaBinding.set_credentials()` installs `bearer-token` as
  an `Authorization: Bearer` header, preferring it over `cookie`. A file written by
  `credenza-manage token mint --deriva-cred` works with every existing `DerivaBinding`
  client.
- **One-shot service tokens.** `deriva-credenza-auth-utils service-login
  --auth-method client_secret_basic --client-id ... --client-secret ...` runs
  `client_credentials` against `/authn/token` and saves the token in the same shape as
  `token mint --deriva-cred`.

What was missing is renewal (Section 3.7). The changes:

1. **The token request, factored out.** `request_client_token()` runs the grant and
   returns the response without saving it, and `revoke_client_token()` revokes a token
   authenticating as the client; both use the existing `ConfidentialClient` adapters
   (`client_secret_basic`, `client_secret_post`, `aws_presigned`). `service_login()`
   uses the first, unchanged in behavior.
2. **The renewing credential.** `CredenzaClientCredentialsAuth`, a
   `requests.auth.AuthBase`, holds the host, client_id, auth method, where the secret
   lives, and the requested resources. It follows Section 3.7: a token on first use,
   a replacement at 80% of `expires_in` and revocation of the one it replaced, the
   current token kept and the renewal retried when a renewal fails, one resend on a
   401, and a backoff while it has no usable token. It reads the secret afresh, from
   the client-credentials file or the secret file, on every mint and never keeps it, so
   a rotation takes effect at the next renewal without a restart. A lock serializes
   renewal, since one binding's `requests.Session` can be used from several threads
   (e.g. hatrac chunked uploads). Tokens are kept in memory only; no file is written.
   The token URL defaults to `<scheme>://<host>/authn/token`, following the binding's
   scheme.
3. **The client-credentials file.** A robot's configuration lives in its own file,
   `~/.deriva/client-credentials.json` (`DEFAULT_CLIENT_CREDENTIALS_FILE`), not in the
   credential file of tokens:

   ```json
   {
     "version": 1,
     "hosts": {
       "ermrest.example.org": {
         "client_id": "robot-foo",
         "auth_method": "client_secret_basic",
         "client_secret": "<secret>",
         "resource": ["urn:deriva:rest:service:all"]
       }
     }
   }
   ```

   Robot configuration is kept out of `credential.json`, which older and third-party
   tools rewrite whole and would erase a robot's only copy of its secret from;
   `credential.json` stays tokens-only. The secret is either inline (`client_secret`, what `robot add` writes by default)
   or referenced by path (`client_secret_file`, e.g. `"/run/secrets/robot-foo"`);
   exactly one must be present. An optional `token_url` overrides the default.
   `read_client_credentials()` treats a missing file as no hosts and refuses a file of
   another version or shape (`ValueError`); writers keep keys they do not know.

   `get_credential(host, ..., client_credentials_file=DEFAULT_CLIENT_CREDENTIALS_FILE)`
   returns the host's robot entry, when there is one, under the in-memory key
   `client-credentials`, adding the file's path so the renewing credential can re-read
   an inline secret after a rotation (`None` skips the file).
   `set_credentials()` checks that key before `bearer-token` and `cookie` and installs
   the renewing credential as the session's `auth`, kept on the binding so
   `_get_new_session()` re-attaches it. So an existing daemon written as
   `PollingErmrestCatalog(..., credentials=get_credential(host))` gains renewal by
   adding its entry, with no code change.
4. **One locking protocol per file.** Every writer holds an exclusive lock for the
   whole read-modify-write:
   - `credential.json` is locked itself and rewritten in place, the protocol every
     released deriva-py already uses, so new and old versions exclude each other.
     `update_credential()` does this, and `save_credential()` re-reads the file under
     the lock, so a concurrent writer's change to another host is never lost. An
     atomic replace under a sidecar lock is not used here: it would not exclude
     released versions, and on Windows `os.replace()` fails while another process
     holds the file open.
   - `client-credentials.json` is written under a lock on the sidecar
     `client-credentials.json.lock` and replaced atomically
     (`update_client_credentials()`), so a crash cannot truncate a robot's secret;
     nothing older reads or writes it. A replace refused on Windows is retried briefly.
   deriva-py locks with portalocker, whose POSIX lock is `fcntl.flock`, the lock
   credenza-manage takes on the same files, so the two exclude each other.
   `save_credential()` changes only `bearer-token`, `cookie` and `auth_type`.
5. **`install-robot`.** `deriva-credenza-auth-utils --host <host> install-robot
   <bundle> [--secret-out <path>] [--client-credentials-file <path>]` installs a
   bundle written by `credenza-manage robot add --export` or `client rotate-secret
   --export` (Section 3.4). `--host` must match the bundle's host, and the bundle's
   `version` is checked. The entry goes into the client-credentials file, with the
   secret inline or written to `--secret-out` (mode 0600) and referenced; the bundle is
   deleted only after a successful install. This is the robot-host half of setting up
   or rotating a robot on another host.
6. **`login` and service tokens.** `login` revokes the token it replaces, but not a
   token marked `auth_type: "service"`: that token was issued to another client, and
   Credenza refuses its revocation by anyone else (Section 5.3), so it is left to
   expire.
7. **The renewing credential does not write the bdbag keychain.** Bag tooling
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
   its one-shot token into the keychain unless `--no-bdbag-keychain` is given. That
   token is a separate session from the robot's renewing one, so renewal does not
   revoke it.
8. **Tests** in `tests/deriva/core/utils/test_credenza_auth_utils.py`: the renewal
   schedule (with a patched clock), re-reading the secret after a rotation, keeping
   the current token when a renewal fails, the backoff without a usable token, the 401
   backstop (once, and not for a streamed body), revoke-on-replace, concurrent first
   use, `get_credential()` and the `set_credentials()` precedence, both files'
   locking and formats (including two concurrent writers of the credential file),
   `install-robot`, and the keychain left untouched; plus end-to-end runs of a real
   `DerivaBinding` against a local token, revoke and resource server.

Known limitation: a keychain token from `service-login` is not renewed, so
`service-login` must be re-run before the token's lifetime runs out. For a client set
up with `robot add` that is every 24 hours at the server default (its idle TTL equals
its absolute lifetime). For a client left at the server's 30-minute default idle TTL,
the token also ends after 30 minutes unused, so `service-login` must be re-run before
any fetch after a quiet spell. A fetch that runs longer than the token's remaining
lifetime fails partway.
