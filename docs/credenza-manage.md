# credenza-manage

`credenza-manage` edits Credenza's client registry (`client_registry.json`): it creates,
changes and removes clients of every kind, and it mints `client_credentials` tokens for
tests, CI and ad hoc use. It replaces hand-editing the registry, including the
secret-hashing step, and catches the mistakes the server would otherwise accept
silently or only report at request time.

The design is in [ADR-0010](ADR-0010-credenza-manage-cli.md). This document is the
operator's guide.

## Running It

`credenza-manage` is installed with Credenza (`pip install .`, or `pip install -e .` for
development) and is also runnable as `python -m credenza.manage`.

Commands are grouped by what they act on: `credenza-manage <group> <action>`.

| Group | Actions |
|-------|---------|
| `client` | `add`, `update`, `delete`, `list`, `show`, `enable`, `disable`, `rotate-secret`, `set-field`, `unset-field`, `set-claim`, `unset-claim` |
| `robot` | `add` |
| `token` | `mint` |
| `secret` | `hash`, `generate` |

`credenza-manage <group> --help` lists a group's actions, and
`credenza-manage <group> <action> --help` every option of an action. `--debug` may go
before the group or after the action; so may `--registry`, for `client` actions (the
only ones that use the registry).

**The server's configuration:** The tool reads Credenza's settings the way the server
does: the process environment, over the first `credenza.env` found
(`/etc/credenza/credenza.env`, `~/credenza.env`, `./config/credenza.env`,
`./credenza.env`), over the server defaults. That gives it the registry file, the
registry reload interval, the session cookie name, the absolute-lifetime ceiling and the
default resource. Run it as the server is run (on the Credenza host, from the server's
working directory) and these match the server's; elsewhere, pass `--registry` and
`--cookie-name`, and set the others as the server has them.

**Which account:** On the Credenza host, run the tool as the account the server runs as
(`sudo -i -u credenza`, say), from the server's working directory. That account can
write the registry, read the session encryption key, and reach the session store with
the server's credentials; a PostgreSQL store using peer authentication admits no other
account, root included. Only commands that write into another account's files need root:
`robot add --owner` and `client rotate-secret --client-credentials-file` for a robot's
file. Run those from a root shell in the same directory. Avoid `sudo credenza-manage`:
sudo resets `PATH` to its `secure_path`, which often leaves out the directory the
command was installed into (`/usr/local/bin` for a system-wide pip install on RHEL), and
`sudo -u` keeps the caller's directory, where the server's configuration may not be
found. `python3 -m credenza.manage` works wherever the package can be imported.

**Which registry file:** `--registry PATH` names the file. Without it, the command uses
`CREDENZA_CLIENT_REGISTRY_FILE` from the server's configuration, and then
`config/client_registry.json`; a relative path is resolved against the current
directory. Every change names the file it wrote, and only `client add` creates a
registry file that does not exist (and says so), so a wrong path shows up at once rather
than as a new, empty registry.

**Output:** stdout carries only a command's result: a generated secret, a token, or the
output of `client list`, `client show`, `secret hash` and `secret generate`. That makes
results safe to capture:

```sh
SECRET=$(credenza-manage client add ci-admin)
TOKEN=$(credenza-manage token mint ci-admin localhost --secret "$SECRET")
```

Status messages, warnings and errors go to stderr. Exit status is 0 on success, 1 on an
error, 2 on a usage error, and 130 when interrupted.

**Debugging:** `--debug` (`credenza-manage --debug client add ...`, or at the end) logs
each step to stderr with timestamps: which registry file was chosen and why, what was
loaded, the validation of every write, where a secret came from, and the token request
and response. It also shows Credenza's own debug output and HTTP connection details, and
full tracebacks for unexpected errors. Secret and token values are never logged.

## How Changes Reach the Server

Credenza reads the registry at startup. A running server sees changes only if it
reloads the registry, which is off by default:

- With `CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL` set (seconds, see
  [configuration.md](configuration.md)), the server checks the file at most once per
  interval and reloads it when it has changed. A script that adds a client and then
  uses it must wait at least that long in between.
- Without it, a change takes effect when the server restarts.
- Each Credenza process reloads on its own, so with several processes a change
  reaches them one by one. Reloading suits single-process standalone and CI
  deployments; multi-process production deployments usually restart instead.

After each change the tool says which applies, from the server's configuration: "the
server reloads the registry within 2 s", or "restart it to apply this change". It says
so only when it wrote the registry that configuration names; for another file (one
given with `--registry` for a server configured elsewhere, such as a container) it
cannot know. `--wait` on any command that changes the registry waits out the reload
interval (plus a margin) after the change, so the next request to the server sees it;
it uses the interval from the server configuration the tool sees, and is refused when
reloading is off there.

**How the file is written:** Every change is written to a temporary file next to the
registry, created with mode 0600 since the registry may hold secrets, and loaded with
the server's own registry loader before it replaces the registry, so the registry never
holds content the server would reject, even for a moment. The replacement is atomic, the
previous content is kept in `<registry>.bak`, and the file's mode, and its owner when run
as root, carry over, so the server can still read a file edited by another account; a
new registry gets the umask's usual mode. A symlinked registry is written through the
link. On POSIX systems a lock (`<registry>.lock`) serializes changes, so two runs at once
cannot lose each other's change. Entries and keys the tool does not manage are preserved
as they are. The file is rewritten with 2-space indentation, so hand formatting is not
kept.

**Registries generated at deploy time:** In some deployments the registry file is not
maintained on the server at all. The deployment tooling writes it on every deploy, from
a template kept in source control whose placeholders, such as
`"client_secret": "${SVC_SECRET}"`, are filled in from a secret store. Editing the
written file there is pointless, since the next deploy replaces it; change the template
instead, and use the tool for the part that is hard to do by hand, the secret's hash
(see [Registries Generated at Deploy Time](#registries-generated-at-deploy-time)).

## Kinds of Client

| Kind | Authenticates with | Created with |
|------|--------------------|--------------|
| Confidential, `client_secret` (the default) | a secret, stored as a bcrypt hash | `client add <id>` |
| Confidential, `aws_presigned` | a presigned AWS STS request proving an IAM role | `client add <id> --adapter aws_presigned --adapter-config '{"role_arn": "..."}'` |
| Public | nothing; it cannot keep a secret (CLIs, browser apps) | `client add <id> --public` |

A client's grant types say which flows it may use: `client_credentials` (a service
acting as itself), `device_code` (a CLI where the user signs in through a browser),
`authorization_code` (an application redirecting the user to sign in), and
`token_exchange` (a service trading a user's token for one scoped to another resource).
The default is `client_credentials`, or `device_code` for a public client.

## Recipes

### Test Identities for CI

A CI job, or a local test stack, can create fabricated identities with no identity
provider, mint their tokens, and hand them to test code. Run the server with
`CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL=1`, and give the tool the same value, so
`--wait` on the last change waits for the server to see both.

```sh
export CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL=1   # as the server has it
credenza-manage --registry "$REG" client add test-admin --claims '{"roles":["admin"]}' > admin.secret
credenza-manage --registry "$REG" client add test-reader --claims '{"roles":["reader"]}' --wait > reader.secret

credenza-manage token mint test-admin localhost --secret-file admin.secret --deriva-cred admin.cred.json
READER=$(credenza-manage token mint test-reader localhost --secret-file reader.secret)
curl -H "Authorization: Bearer $READER" https://localhost/ermrest/catalog/1
```

Prefer bearer tokens. `--deriva-cred` writes the same `bearer-token` entry deriva-py's
own `service-login` writes (marked `"auth_type": "service"`), keyed by the host name, so
any deriva-py client reading that credential file uses it. curl, requests and most HTTP
clients can send the token themselves in an `Authorization: Bearer` header, which the
server checks before any cookie.

`--deriva-cred` will not quietly replace a person's login. A host entry holds one when it
has a `cookie` (a legacy login) or a `bearer-token` not marked `service` (a device login,
or an older entry). In deriva-py's default credential file (`~/.deriva/credential.json`,
the current user's or `--owner`'s) that is refused, before a token is minted, unless
`--replace` is given; in any other file it is replaced with a warning. A replaced login
is gone, and its session, issued to another client, stays live until it expires, so log
out first where you can. A token minted earlier (`service`) is replaced without comment.

For clients that can only send a cookie, `--cookiejar PATH` writes a Netscape-format
cookie file for `curl -b` and `requests`. (A `cookie` entry in a deriva-py credential
file is a person's legacy login, so `--deriva-cred` never writes one.) A cookie works
only under the name the server uses. Without `--cookie-name`, `token mint` works the
name out as the server does, from the server's configuration (see
[Running It](#running-it)): `CREDENZA_COOKIE_NAME` when set, else `webauthn` when
`CREDENZA_ENABLE_LEGACY_API` is true, else `credenza`. Away from the server's
configuration, pass `--cookie-name`. A cookie under the wrong name is not an error: the
server ignores it and treats the request as anonymous.

Credential and cookie files are written with mode 0600 (never readable by others, even
while being written), and an existing file keeps its other entries and, when the tool
runs as root, its owner, so that minting into a service account's file as root does
not take the file away from that account. A file the tool creates is the running user's;
`--owner USER` (as root) gives it, and any directories created for it, to that account
instead. The credential file is rewritten in place under an exclusive lock on the file
itself, the lock every deriva-py takes on it, so a concurrent deriva-py `login` cannot
lose the change, or have its own lost. The tool locks only on POSIX systems; on Windows
it takes no lock, so do not mint into a credential file that something else is writing
at the same moment.

A test run is shorter than a token's lifetime, so one `token mint` per identity per run is
enough. `token mint` does not retry: a failure is reported at once with the HTTP status and
the server's error message.

### A Service Account

```sh
credenza-manage client add ingest-svc --desc "Nightly ingest" \
    --scopes ingest --max-session-ttl 7200 \
    --claims '{"name": "Ingest Service Account", "roles": ["curator"]}'
```

The generated secret is printed once; give it to the service, which then uses the
`client_credentials` grant (for a deriva-py program, `deriva-credenza-auth-utils
service-login --auth-method client_secret_basic`). The `additional_claims` become the
session's identity attributes, as a real login's would. The service's subject is
`urn:credenza:client:auth:client_secret:<client_id>`.

### A Robot Daemon

A robot is a long-running service account process, such as a catalog worker, that must
stay authenticated for months. No token lives that long, so a robot holds its client
secret and gets itself a fresh token before each one ends: its deriva-py client renews
at 80% of the token's lifetime, revokes the token it replaced, and re-reads the secret
each time, so a rotated secret takes effect without a restart. This needs a deriva-py
that reads a client-credentials file.

The robot's configuration lives in its own file, `~/.deriva/client-credentials.json`,
apart from the tokens in `~/.deriva/credential.json`, which older deriva-py tools rewrite
whole and would otherwise erase the robot's secret from:

```json
{
  "version": 1,
  "hosts": {
    "catalog.example.org": {
      "client_id": "curation-bot",
      "auth_method": "client_secret_basic",
      "client_secret": "...",
      "resource": ["urn:deriva:rest:service:all"]
    }
  }
}
```

An entry names its secret inline (`client_secret`) or in a file (`client_secret_file`),
and may give a `token_url` (default `<scheme>://<host>/authn/token`, following the
binding's scheme). For a host with an entry, deriva-py's `get_credential()` returns it,
and a `DerivaBinding` uses the renewing credential in preference to any token stored
for that host. So a daemon that builds its catalog with
`ErmrestCatalog("https", host, catalog_id, credentials=get_credential(host))` (or any
other `DerivaBinding`) becomes a renewing robot with no code change. Every writer of the file
(this tool and deriva-py's `install-robot`) holds an exclusive lock on
`client-credentials.json.lock` while it reads and changes the file, then replaces the
file in one step, so a reader never sees it half written. A file of another `version` is
refused, not rewritten.

The renewing credential revokes each token it replaces, so a long-running daemon holds
one live session at a time. Its last token outlives the process unless the process
revokes it: call the binding's `close()` when done (in a `finally:`, or a daemon's
shutdown handler). A short script that skips this leaves a session behind until it
expires. `close()` is safe on any binding: it revokes only a robot's token, never a
person's login, and the binding stays usable.

`robot add` sets up both sides in one step, on the host the robot runs on. With
`--owner` it writes into the daemon's account, so it runs as root (see
[Which account](#running-it)):

```sh
credenza-manage robot add curation-bot catalog.example.org \
    --owner curbot --claims '{"roles": ["curator"]}' --check
```

- The client gets the `client_credentials` grant, the `client_secret` adapter, and an
  absolute lifetime of the server's ceiling (86400 s unless raised; `--absolute-lifetime`
  sets another). Its idle TTL equals that lifetime, so its sessions last the full
  lifetime however busy or quiet the robot is; it renews about every 19 hours at the
  default. In `client list` it is the `client_credentials` client whose `idle_ttl` equals
  its `absolute_lifetime`.
- The secret is generated and never printed. It goes into the host's entry in the
  daemon's client-credentials file (`~/.deriva/client-credentials.json` of `--owner`, or
  `--client-credentials-file PATH`), inline by default; other hosts in the file are kept.
  With `--secret-out PATH` the secret goes in a file of its own (mode 0600) that the
  entry names, which suits secrets mounted from a secret store.
- `--owner` gives the files, and any directories created for them, to the daemon's
  account; it needs root. The lock file next to the client-credentials file goes to the
  owner of its directory, so the daemon's own deriva-py can take the same lock.
- A client-credentials file this tool cannot write (another version) is refused before
  the client is registered. If writing the files fails, the client is removed from the
  registry again, so a failed run leaves nothing behind.
- `--check` gets a token with the stored secret, prints the session the robot gets
  (its identity and attributes), and revokes the token. While the server has not yet
  reloaded the registry it retries, up to the reload interval plus a margin
  (`--check-timeout` sets another limit); when the server configuration shows reloading
  is off, it says at once that the server must be restarted first.

For a robot on another host, `--export PATH` writes a setup bundle (the host, token URL
and entry, secret inline, mode 0600) instead of local files; copy it to the robot's
host and install it there with `deriva-credenza-auth-utils --host HOST install-robot PATH`
(the host must match the bundle's; `--secret-out FILE` keeps the secret in a file of its
own), which puts the entry in that account's `~/.deriva/client-credentials.json` (or
`--client-credentials-file FILE`) and deletes the bundle. The bundle carries the secret,
so move it as you would the secret.

To rotate a robot's secret, point `client rotate-secret` at where the robot reads it;
the new secret is then written there and not printed. Writing into the daemon's
client-credentials file needs root, as for `robot add --owner`:

```sh
credenza-manage client rotate-secret curation-bot --client-credentials-file ~curbot/.deriva/client-credentials.json
credenza-manage client rotate-secret curation-bot --secret-out /run/secrets/curation-bot
credenza-manage client rotate-secret curation-bot --export cb.bundle --hostname catalog.example.org
```

An entry that reads its secret from a file must have that file updated in the same
command (`--secret-out`), or the rotation is refused before anything changes: a robot
left with the old secret fails at its next renewal. A running robot picks up the new
secret at its next renewal.

What a robot does when it cannot get a token, as its log shows it (logger
`deriva.core.utils.credenza_auth_utils`):

- **A renewal fails** (Credenza unreachable, the client disabled, a rotation the robot
  has not seen): each failure is logged at ERROR. The robot keeps using its current
  token, which still has a fifth of its lifetime left, and retries after a minute (or
  half the time left, if that is shorter).
- **The token runs out** with renewals still failing: requests fail. The robot tries
  again once a minute, and requests in between fail at once without contacting
  Credenza. The first success restores it, with no restart.

Disabling a robot's client therefore stops it within its token's lifetime (at most a
day at the server default), with ERROR lines from the first failed renewal on;
`client disable --revoke-sessions` stops it at once (see Ending Sessions).

The robot's tokens are never copied into the bdbag keychain, which bag tools read: a
copy would be revoked at the robot's next renewal. A robot that fetches bags gets a
separate token for that with `deriva-credenza-auth-utils service-login`, which must be
run again before that token's lifetime runs out.

### An AWS Role-Based Service

A service running in AWS can authenticate with its IAM role instead of a secret:

```sh
credenza-manage client add etl --desc "Containerized ETL" \
    --adapter aws_presigned \
    --adapter-config '{"role_arn": "arn:aws:iam::123456789012:role/etl"}' \
    --scopes etl-ingest --max-session-ttl 7200 --absolute-lifetime 86400
```

There is no secret to print or rotate. The client signs an AWS STS request with its
role credentials (deriva-py: `service-login --auth-method aws_presigned`); `token mint` does
not apply to it.

### A Public CLI Client

```sh
credenza-manage client add my-cli --public --desc "Command-line tool"
```

A public client has no adapter and no secret, and defaults to the `device_code` grant.
It cannot use `client_credentials`, which authenticates the client itself. It can be
given `token_exchange`, but the server then exchanges tokens for it without
authenticating it, so anyone holding a user's token can exchange it as this client; the
tool warns. A device login's session lifetime comes from the realm's configuration, not
from the client's `max_session_ttl_seconds` or `absolute_session_lifetime_seconds`.

### A Web Application with Consent

A confidential application that signs users in, calls services as the user, and asks
the user's consent first:

```sh
credenza-manage client add portal --desc "Data Portal" \
    --grant-types authorization_code,token_exchange \
    --redirect-uris https://portal.example.org/callback \
    --token-exchange-targets urn:deriva:rest:service:all \
    --resources urn:deriva:rest:service:all,https://portal.example.org/api \
    --scopes openid,email,profile --default-scopes "" \
    --require-consent --consent-display-name "Data Portal"
credenza-manage client set-field portal consent_labels \
    '{"https://portal.example.org/api": "Use the Data Portal API on your behalf"}'
```

`authorization_code` needs `--redirect-uris` and `token_exchange` needs
`--token-exchange-targets`; without them the grant cannot be used, and the tool warns.

### A Public Browser Client

A browser application using the authorization code flow with PKCE:

```sh
credenza-manage client add chat-ui --public --grant-types authorization_code \
    --redirect-uris https://chat.example.org/callback \
    --scopes openid,email,profile --default-scopes "" --require-consent
```

### Changing a Client

`client update` changes only the settings given:

```sh
credenza-manage client update ingest-svc --desc "Hourly ingest" --max-session-ttl 3600
credenza-manage client update portal --redirect-uris https://portal.example.org/callback,https://staging.example.org/callback
credenza-manage client update ingest-svc --claims '{"name": "Ingest", "roles": ["curator", "writer"]}'  # replaces all claims
```

- A list option given as `''` clears that setting, except `--grant-types`: a client needs
  at least one grant.
- `--resources` (or `--scopes`) carries the default resources (or scopes) along when they
  were the same as the allowed list before; defaults set apart are left as they are, and
  must stay a subset of the new allowed list.
- `--adapter` replaces the client's authentication (switching to `client_secret`
  generates and prints a new secret, or takes `--secret`/`--secret-file`), `--public`
  removes it, and `--adapter-config` without `--adapter` merges settings into the
  current adapter, e.g. a new `role_arn`. A `client_credentials` client must change its
  grants in the same command to become public: `--public --grant-types device_code`.
- `client set-claim` and `client unset-claim` change one key of `additional_claims`.
- `client set-field` and `client unset-field` change any other field the server reads, by
  its registry name, with a JSON value:
  `client set-field portal allowed_auth_methods '["client_secret_basic"]'`. A field name
  the server does not know is refused, so a misspelling cannot slip in, and so is a
  value of the wrong JSON type: the server would silently reinterpret it (a string
  `"false"` for `enabled` counts as true; a string for a list becomes a list of its
  characters). `adapter` and `public` are not settable this way; they change together,
  through `client update --adapter` or `--public`.

### Rotating, Disabling and Removing

```sh
credenza-manage client rotate-secret ingest-svc                          # new random secret, printed once
credenza-manage client rotate-secret ingest-svc --secret-file new.secret # a secret of your choosing, not printed
credenza-manage client disable ingest-svc                                # stops new tokens
credenza-manage client enable ingest-svc
credenza-manage client delete ingest-svc
```

Rotating, disabling and deleting stop the client from getting new tokens once the
server sees the change. Tokens already issued stay valid until they reach their idle
TTL or absolute lifetime, unless you end them (next section). `client disable` keeps the
entry, claims and secret hash for re-enabling.

### Ending Sessions

On the Credenza host, with the server's configuration, the tool can list and end live
sessions, reading the server's session store directly. Each command takes one selector:

- `--client ID`: the sessions issued to a registered client, of any type: a robot's or
  service's `client_credentials` sessions, device logins through a public client such
  as `deriva-py`, sessions an intermediary derived by token exchange.
- `--identity IDENTITY`: one person's (or service's) sessions of every type: browser
  logins, device logins, and sessions derived from them. The identity is the one the
  audit log records and resource servers see, `<iss>/<sub>` (a service's is its bare
  `sub`, e.g. `urn:credenza:client:auth:client_secret:curation-bot`), worked out with the
  realm's claim map from the server's IdP profiles.
- `--session ID ...`: exactly the sessions named, e.g. from the audit log.

```sh
credenza-manage session list --client curation-bot                # type, identity, age, last activity, expiry
credenza-manage session list --identity https://sts.nih.gov/abc123
credenza-manage session revoke --identity https://sts.nih.gov/abc123
credenza-manage session revoke --session 3c774e40-d188-4c7d-8322-cd51933c31cc
credenza-manage client disable curation-bot --revoke-sessions
```

- `session list` shows the live sessions, oldest first: type, identity, the client each
  was issued to, when it was created, how long ago it was last used, and when it
  expires idle and absolutely. Use it to see what a revoke would end.
- `session revoke` ends them, as the server would. Each is audited as a
  `session_revoked_by_operator` event (with the session's type, the selector, and the
  account that ran the command) where the server's audit events go: syslog, when
  `CREDENZA_AUDIT_USE_SYSLOG` is on and the host has it, else stderr. Resource servers
  cache a session for up to 60 s, so a revoked session can be honored that long.
- Only Credenza's session ends. Upstream IdP tokens that a browser or device login held
  (a Globus refresh token, say) are not revoked at the IdP; they stay valid there until
  they expire, though nothing in Credenza refers to them any more. A logout or `/revoke`
  through the server does revoke them.
- Ending sessions does not stop new ones. A client's next token request gets a new
  session: disable it, or rotate its secret, first. A person can sign in again: to keep
  them out, act at the identity provider or on their authorization data. After their
  authorization changes (a role removed, an access request no longer approved), ending
  their sessions makes their next login pick up the change at once.
- `client disable --revoke-sessions` does both, in the right order: it disables the
  client, waits until the server has reloaded the registry, then ends the sessions, so
  the client cannot mint a replacement in between. It needs to know when that is: it is
  refused, before anything changes, when the registry is not the one the server
  configuration names or the server does not reload it
  (`CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL` unset or 0). Then disable the client,
  restart the server (or wait for its reload), and run `session revoke`.

The store is opened from the server's configuration (`CREDENZA_STORAGE_BACKEND` and its
URL and credentials, `CREDENZA_ENCRYPT_SESSION_DATA` and the encryption key), so these
commands need the access the server itself has: run them as the server's account (see
[Which account](#running-it)). The Memory backend lives inside the server process and is refused:
only a restart ends its sessions. Records are read without ever being changed: if none
can be read, the encryption setting or key is not the server's, and the command stops
without touching anything.

**In a container:** the tool reads the store's credentials the way the server does, from
`credenza.env` and the environment. When a container's entrypoint puts secrets into the
server's environment only (for example a database password read from `/run/secrets/`
and referenced from `credenza.env` as `${CREDENZA_DB_PASSWORD}`), a `docker exec` shell
does not have them: the `session` commands then fail to authenticate to the store
(Redis reports `AuthenticationError: invalid username-password pair`) or cannot decrypt
its records. The `client` commands are unaffected; they read only the registry. Set the
same variables in the shell first, for example:

```sh
docker exec <container> bash -c 'export CREDENZA_DB_PASSWORD="$(tr -d "\r\n" < /run/secrets/credenza_db_password)" CREDENZA_ENCRYPTION_KEY="$(tr -d "\r\n" < /run/secrets/credenza_encryption_key)"; credenza-manage session list --client <client_id>'
```

The secret file names depend on the deployment; use the ones its entrypoint reads.

### Registries Generated at Deploy Time

When deployment tooling writes the registry from a template, the template (or the secret
store that fills it) should hold the secret's hash, not the secret: then the plaintext
secret lives only with the client that uses it, and neither the template, the secret
store nor the written registry file can be used to authenticate as the client.

```sh
credenza-manage secret generate    # a new secret and its hash: {"client_secret": "...", "client_secret_hash": "bcrypt:..."}
credenza-manage secret hash        # the hash of an existing secret (prompts twice)
```

Give the `client_secret` to the client, and put the hash in the template in place of a
plaintext secret:

```json
"adapter": {"name": "client_secret", "client_secret_hash": "${SVC_SECRET_HASH}"}
```

### Looking at the Registry

`client list` shows one row per client: authentication (`client_secret`, `aws_presigned`
or `public`), grant types by short name, enabled, creation and secret-rotation times (for
clients the tool created), lifetimes and claim keys. `client list --long` (`-l`) adds the
realm (`-` when the server derives it, one realm per client) and the description.
`client show <client_id>` prints the full
entry with secrets replaced by markers; a plaintext secret is marked as such, since one
in the registry is worth replacing with `client rotate-secret`.

## Rules the Tool Enforces

These checks apply to `client add`, `client update`, `client set-field` and `client unset-field` alike, in
addition to the server's own validation of every write.

Where a rule concerns settings the command did not touch (an entry written by hand, or
by an older version), the tool warns and leaves the entry as it is, so it stays
editable; it refuses only what the command itself would introduce.

**Lifetimes:** A client's `max_session_ttl_seconds` (server default 1800 s) caps the
sessions it gets through `client_credentials`, `authorization_code` and
`token_exchange`, and is the idle TTL of a `client_credentials` session: a token that
goes unused that long ends. Its `absolute_session_lifetime_seconds` applies to
`client_credentials` sessions only, and ends them regardless of use. Neither affects
device logins, whose lifetime comes from the realm's configuration. The tool checks the
two against each other, and against the ceiling, only for clients with the
`client_credentials` grant. The server caps every absolute
lifetime at `CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS` (86400 s by default; it can
be raised, with no upper limit, and lifetimes above 14 days are audited), and shortens
an idle TTL longer than the absolute lifetime, so `expires_in` is always honest.

- An absolute lifetime shorter than the idle TTL is refused: the entry would contradict
  itself.
- An absolute lifetime above the server's ceiling gets a warning: the server will end
  those sessions at the ceiling.
- An idle TTL the server will shorten gets a note.

The tool reads the ceiling from the server's configuration (see
[Running It](#running-it)).

**Grant types:** Only the four grants the token endpoint implements are accepted, by
short name or URN.

- A public client cannot have `client_credentials`: the server would answer with an
  error, finding nothing to authenticate the client with.
- A `client_credentials` client needs at least one allowed resource; without one the
  server answers with an error.
- A public client with `token_exchange` is allowed, with a warning: the server
  exchanges tokens for a public client without authenticating it.
- `authorization_code` without redirect URIs, and `token_exchange` without targets, get
  a warning: the grant cannot be used.

**Authentication methods:** `--auth-methods` must name methods the client's adapter
implements (`client_secret_basic` and `client_secret_post` for `client_secret`,
`aws_presigned_getcalleridentity` for `aws_presigned`), compared without regard to case.
With the `client_secret` adapter, an unknown method makes every token request from that
client fail with a server error; the `aws_presigned` adapter skips unknown methods, and
refuses the client only if none of its methods is known.
Without the option, the client may use every method its adapter implements.

**Resources and scopes:** Allowed resources bound what a client's tokens may be used
for (default: the server's `CREDENZA_LEGACY_DEFAULT_RESOURCE`,
`urn:deriva:rest:service:all` unless configured); default resources are what a token gets
when the request names none. Defaults must be a subset of the allowed list. `client add`
sets the defaults equal to the allowed list unless told otherwise. What an empty default
list means depends on the grant: a `client_credentials` request that names no resource
is refused; a token exchange that names none gets every resource it is permitted.

Scopes differ in one important way: an empty `allowed_scopes` list means the server does
not restrict scopes at all, for any grant. `client add` leaves it empty unless
`--scopes` is given, so a client meant to be limited to particular scopes must name
them.

**Secrets:** Secrets are generated with 256 bits of randomness (never starting with
`-`, so they can follow an option on a command line), stored only as bcrypt hashes, and
printed at most once. An empty secret is refused (it would authenticate with no
password), and so is one longer than 72 bytes, bcrypt's limit. Secrets enter the
registry only through `--secret`, `--secret-file`, generation, `client rotate-secret`,
and the hashes `secret hash` and `secret generate` produce: `--adapter-config` and
`client set-field` refuse secret keys, and `client set-field` cannot change the adapter
at all. A secret given on the command line is visible in shell history and the process
list; prefer the generated secret, `--secret-file`, or the prompt.

## Command Summary

| Command | Purpose |
|---------|---------|
| `client add <id>` | Register a client of any kind. |
| `client update <id>` | Change the settings given. |
| `client set-field <id> <field> <json>` / `client unset-field <id> <field>` | Set or remove any field the server reads. |
| `client set-claim <id> <key> <json>` / `client unset-claim <id> <key>` | Set or remove one `additional_claims` key. |
| `client rotate-secret <id> [<secret>\|random] [--secret-file PATH]` | Rotate a `client_secret` client's secret; with `--client-credentials-file`, `--secret-out` or `--export`, write it where a robot reads it. |
| `robot add <id> <host>` | Register a robot and write its daemon's client-credentials entry (or an `--export` bundle). |
| `client enable <id>` / `client disable <id> [--revoke-sessions]` | Allow or stop new tokens for a client; with `--revoke-sessions`, also end its live sessions once the server has seen the disable. |
| `session list` / `session revoke` with `--client ID`, `--identity IDENTITY` or `--session ID ...` | List or end live sessions -- a client's, a person's, or those named -- from the server's session store (on the Credenza host). |
| `client delete <id>` | Remove a client. |
| `client list` / `client show <id>` | Inspect the registry; secrets are never shown. |
| `secret hash` / `secret generate` | Print the hash of a secret, or a new secret and its hash, for registries generated at deploy time. |
| `token mint <id> <host>` | Get a `client_credentials` token; print it, and optionally write credential or cookie files. |
