#
# Copyright 2026 University of Southern California
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""credenza-manage: manage the clients in Credenza's client registry.

Creates, changes and removes any kind of client (confidential with any registered
adapter, or public), and mints client_credentials tokens. Edits client_registry.json
directly (see docs/ADR-0010-credenza-manage-cli.md).
Every write is validated with the server's own loader before it replaces the file,
is atomic, and keeps the previous content in <registry>.bak.

Output convention: stdout carries only a command's result (a generated secret, a
token, list and show output), so it can be captured (SECRET=$(credenza-manage
client add ...)). Status, errors and --debug output are logged to stderr. Secret and
token values are never logged.
"""
import argparse
import contextlib
import datetime
import getpass
import http.cookiejar
import json
import logging
import os
import secrets
import shutil
import sys
import tempfile
import time

import bcrypt
import requests

from credenza import env_config
from credenza.api.auth.client import DEFAULT_CLIENT_AUTH_MAX_SESSION_TTL
from credenza.api.auth.client.adapters.adapter import list_adapters
from credenza.api.auth.client.client_registry import load_client_registry
from credenza.api.common.claim_mapper import build_realm_claim_maps
from credenza.api.common.grant_type import GrantType
from credenza.api.session.storage.factory import create_session_store
from credenza.api.session.storage.session_store import SessionType
from credenza.rest.helpers import parse_reload_interval
from credenza.telemetry.audit.identity import audit_identity
from credenza.telemetry.audit.logger import audit_event, init_audit_logger

PROG = "credenza-manage"
DEFAULT_REGISTRY = "config/client_registry.json"
DEFAULT_RESOURCE = "urn:deriva:rest:service:all"
# server default for absolute_session_lifetime_seconds (CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS)
DEFAULT_ABSOLUTE_LIFETIME = 86400
NEW_REGISTRY_VERSION = "1"
CLIENT_SECRET_ADAPTER = "client_secret"

# Grant types the token endpoint implements, under the names registry files use.
SUPPORTED_GRANT_TYPES = {
    "client_credentials": GrantType.CLIENT_CREDENTIALS,
    "device_code": GrantType.DEVICE_CODE,
    "authorization_code": GrantType.AUTHORIZATION_CODE,
    "token_exchange": GrantType.TOKEN_EXCHANGE,
}
# The grant that authenticates the client itself, so a public client cannot use it: the
# server answers 500, finding no adapter. (token_exchange skips client authentication for
# a public client instead, which is allowed but warned about.)
CONFIDENTIAL_ONLY_GRANTS = {GrantType.CLIENT_CREDENTIALS}

# Adapter keys that hold secret material; only the secret options write them.
SECRET_ADAPTER_KEYS = ("client_secret", "client_secret_hash", "client_secret_hash_scheme")

# bcrypt hashes at most 72 bytes: bcrypt >= 5 refuses longer input, older versions
# silently ignore the rest, so any secret sharing the first 72 bytes would match.
MAX_SECRET_BYTES = 72

# Client fields load_client_registry() reads, with the JSON type each must have. The
# server's loader applies bool() and list() to some of them, so a value of the wrong type
# changes meaning silently ("false" is true; "read" becomes ["r", "e", "a", "d"]).
# set-field and unset-field accept only these, so a misspelled field cannot slip through
# (the loader ignores unknown keys). Not here: "adapter", changed through client
# add/update and rotate-secret, which keep secret material off the command line; and
# "public", changed through client update --public/--adapter, which keep it consistent
# with the adapter.
_STR_LIST = "list of strings"
FIELD_TYPES = {
    "desc": "string",
    "realm": "string",
    "enabled": "boolean",
    "allowed_grant_types": _STR_LIST,
    "allowed_auth_methods": _STR_LIST,
    "allowed_resources": _STR_LIST,
    "default_resources": _STR_LIST,
    "allowed_scopes": _STR_LIST,
    "default_scopes": _STR_LIST,
    "allowed_claims": _STR_LIST,
    "additional_claims": "object",
    "allowed_redirect_uris": _STR_LIST,
    "allowed_introspection_resources": _STR_LIST,
    "introspection_include_claims": _STR_LIST,
    "allowed_token_exchange_targets": _STR_LIST,
    "max_session_ttl_seconds": "positive integer",
    "absolute_session_lifetime_seconds": "positive integer",
    "require_consent": "boolean",
    "consent_display_name": "string",
    "consent_labels": "object of strings",
    "required_claims": "object",
    "denied_message": "string",
}
SETTABLE_FIELDS = tuple(FIELD_TYPES)
# operator metadata this tool maintains (ignored by the server)
METADATA_FIELDS = ("created_at", "secret_rotated_at")
DEFAULT_COOKIE_NAME = env_config.DEFAULT_COOKIE_NAME
TOKEN_REQUEST_TIMEOUT = 30

# not __name__, which is "__main__" under python -m credenza.manage
LOGGER_NAME = "credenza.manage"
# libraries whose debug output is useful with --debug (registry validation, HTTP)
DEBUG_LOGGERS = ("credenza", "urllib3")

log = logging.getLogger(LOGGER_NAME)


class ManageError(Exception):
    """An error reported to the operator without a traceback."""


class TokenRequestError(ManageError):
    """The token endpoint answered with an error; status is its HTTP status."""

    def __init__(self, message: str, *, status: int):
        super().__init__(message)
        self.status = status


# small helpers

def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CliFormatter(logging.Formatter):
    """Plain messages for status, "credenza-manage: error: ..." for problems.

    With --debug every line also carries a timestamp, level and logger name.
    """

    def __init__(self, debug: bool):
        super().__init__("%(asctime)s %(levelname)s %(name)s: %(message)s" if debug else "%(message)s")
        self.debug = debug

    def format(self, record):
        text = super().format(record)
        if not self.debug and record.levelno >= logging.WARNING:
            text = f"{PROG}: {record.levelname.lower()}: {text}"
        return text


def configure_logging(debug: bool):
    """Send this tool's log records (and, with --debug, its libraries') to stderr.

    Returns a function that restores the loggers' previous state, so main() can be
    called repeatedly in one process (as the tests do) without stacking handlers or
    leaving library loggers changed.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(CliFormatter(debug))
    level = logging.DEBUG if debug else logging.INFO
    names = (LOGGER_NAME,) + (DEBUG_LOGGERS if debug else ())
    saved = []
    for name in names:
        logger = logging.getLogger(name)
        saved.append((logger, logger.level, logger.propagate))
        logger.addHandler(handler)
        logger.setLevel(level)
        logger.propagate = False

    def restore():
        for logger, prev_level, prev_propagate in saved:
            logger.removeHandler(handler)
            logger.setLevel(prev_level)
            logger.propagate = prev_propagate

    return restore


def split_list(value: str) -> list:
    """Parse a comma-separated option value into a list, dropping empty items."""
    return [item.strip() for item in value.split(",") if item.strip()]


def positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}")
    if n <= 0:
        raise argparse.ArgumentTypeError(f"must be positive: {value!r}")
    return n


def parse_json(value: str, what: str):
    try:
        return json.loads(value)
    except json.JSONDecodeError as ex:
        raise ManageError(f"{what} is not valid JSON: {ex}")


def generate_secret() -> str:
    """256 random bits, URL-safe. Never starts with "-", so it can follow an option on a
    command line (--secret "$SECRET") without being taken for one."""
    while True:
        secret = secrets.token_urlsafe(32)
        if not secret.startswith("-"):
            return secret


def check_secret(secret: str) -> None:
    if not secret:
        raise ManageError("the client secret is empty; an empty secret would authenticate with no password")
    if len(secret.encode("utf-8")) > MAX_SECRET_BYTES:
        raise ManageError(f"the client secret is longer than {MAX_SECRET_BYTES} bytes, bcrypt's limit; "
                          f"use a shorter one (a generated secret is 43)")


def hash_secret(secret: str) -> str:
    """Hash a client secret in the form the client_secret adapter verifies."""
    check_secret(secret)
    return "bcrypt:" + bcrypt.hashpw(secret.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def supplied_secret(args):
    """The secret given with --secret or --secret-file, or None to generate one."""
    if getattr(args, "secret_file", None) is not None:
        return read_secret_file(args.secret_file)
    return getattr(args, "secret", None)


def read_secret_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            secret = fh.read().strip()
    except OSError as ex:
        raise ManageError(f"cannot read secret file {path}: {ex}")
    if not secret:
        raise ManageError(f"secret file {path} is empty")
    log.debug(f"client secret from {path}")
    return secret


# the server's configuration, read as the server reads it (env_config.py)

def server_config() -> dict:
    """CREDENZA_* settings from the environment, the first credenza.env found, and the
    server defaults, decoded, as the server's load_config() reads them."""
    return env_config.read_env_config()


def server_ceiling():
    """The server's absolute-lifetime ceiling (CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS)."""
    value = server_config().get("MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", DEFAULT_ABSOLUTE_LIFETIME)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        log.warning(f"ignoring CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS={value!r}: not a positive "
                    f"number; assuming the default {DEFAULT_ABSOLUTE_LIFETIME} s")
        return DEFAULT_ABSOLUTE_LIFETIME
    return int(value)


def server_cookie_name() -> str:
    """The session cookie name the server uses (CREDENZA_COOKIE_NAME, else by legacy mode)."""
    return env_config.cookie_name(server_config())


def server_default_resource() -> str:
    """The deployment's default resource (CREDENZA_LEGACY_DEFAULT_RESOURCE), which
    client add uses when no --resources is given."""
    value = server_config().get("LEGACY_DEFAULT_RESOURCE")
    return value if isinstance(value, str) and value else DEFAULT_RESOURCE


def server_reload_interval():
    """The server's CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL in seconds (0 when reloading
    is off), validated as the server validates it; None when the value is invalid (the
    server would refuse to start)."""
    value = server_config().get("CLIENT_REGISTRY_RELOAD_INTERVAL")
    try:
        return parse_reload_interval(value)
    except ValueError as ex:
        log.warning(f"{ex}; the server would not start with it")
        return None


def configured_registry_path() -> str:
    """The registry file the server's configuration names (CREDENZA_CLIENT_REGISTRY_FILE),
    else the server's default."""
    configured = server_config().get("CLIENT_REGISTRY_FILE")
    return str(configured) if configured else DEFAULT_REGISTRY


def same_file(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


# margin added to the reload interval by --wait, so the server's next check is due
WAIT_MARGIN_SECONDS = 0.5


def wait_interval() -> float:
    """The reload interval --wait waits out; refuses when reloading is off, since then
    no wait makes the server see the change."""
    interval = server_reload_interval()
    if not interval:
        raise ManageError("--wait needs the server's CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL, and it is "
                          "unset or 0 here: give this tool the server's value, or restart the server instead")
    return interval


def report_reload(path: str, wait_seconds) -> None:
    """After a change to the registry, wait for a server to see it (--wait), or say when
    it will.

    --wait sleeps the reload interval plus a margin, so the server's next check is due
    and its next request reloads the registry. Without it, a note is printed, but only
    when the file written is the registry the server configuration (as this tool sees
    it) names; for any other file, such as one given with --registry for a server
    configured elsewhere (a container), the tool cannot know and logs at debug level.
    """
    if wait_seconds is not None:
        seconds = wait_seconds + WAIT_MARGIN_SECONDS
        log.info(f"waiting {seconds:g} s for the server to reload the registry "
                 f"(CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL is {wait_seconds:g} s)")
        time.sleep(seconds)
        return
    if not same_file(path, configured_registry_path()):
        log.debug(f"{path} is not the registry the server configuration here names "
                  f"({configured_registry_path()}); not reporting when a server sees the change")
        return
    interval = server_reload_interval()
    if interval is None:
        return
    if interval == 0:
        log.info("note: the server does not reload the registry (CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL "
                 "is 0); restart it to apply this change")
    else:
        log.info(f"note: the server reloads the registry within {interval:g} s "
                 f"(CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL)")


# registry file I/O

def registry_path(args) -> str:
    """--registry, else CREDENZA_CLIENT_REGISTRY_FILE from the server configuration (the
    environment or credenza.env), else config/client_registry.json. A relative path is
    resolved against the current directory."""
    if getattr(args, "registry", None):
        source, path = "--registry", args.registry
    else:
        configured = server_config().get("CLIENT_REGISTRY_FILE")
        if configured:
            source, path = "CREDENZA_CLIENT_REGISTRY_FILE", str(configured)
        else:
            source, path = "default", DEFAULT_REGISTRY
    log.debug(f"client registry: {os.path.abspath(path)} (from {source})")
    return path


@contextlib.contextmanager
def sidecar_lock(path: str):
    """Hold an exclusive lock on <path>.lock for a read-modify-write of a file that is
    written by atomic replacement (the registry, a client-credentials file), so two
    concurrent writers cannot lose each other's change. The lock is on a sidecar because
    the file itself is replaced, not rewritten. A lock file created by root goes to the
    owner of its directory, so the account that owns the files (a robot daemon) can take
    the same lock. POSIX only: fcntl.flock, which deriva-py's portalocker also takes on
    POSIX; on other platforms there is no locking."""
    try:
        import fcntl  # POSIX only
    except ImportError:
        log.debug(f"no fcntl on this platform; {path} is not locked")
        yield
        return
    lock_path = os.path.realpath(path) + ".lock"
    created = not os.path.exists(lock_path)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if created and os.geteuid() == 0:
            directory = os.stat(os.path.dirname(lock_path))
            os.fchown(fd, directory.st_uid, directory.st_gid)
        fcntl.flock(fd, fcntl.LOCK_EX)
        log.debug(f"locked {lock_path}")
        yield
    finally:
        os.close(fd)


# registry files written by the current command (save_document appends)
_written = []


def locked(func):
    """Wrap a command that changes the registry: run it under sidecar_lock(), then, if
    it wrote the registry, wait for or report the server's reload (report_reload)."""
    def run(args):
        wait_seconds = wait_interval() if getattr(args, "wait", False) else None
        path = registry_path(args)
        _written.clear()
        with sidecar_lock(path):
            result = func(args)
        if result == 0 and _written:
            report_reload(_written[-1], wait_seconds)
        return result
    run.__name__ = func.__name__
    return run


def default_file_mode() -> int:
    """The mode a new file gets under the current umask."""
    umask = os.umask(0)
    os.umask(umask)
    return 0o666 & ~umask


def load_document(path: str, *, create: bool = False) -> dict:
    """Load the registry as a plain JSON document, without the server's normalization.

    With create=True a missing file yields a new, empty registry document.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        if not create:
            raise ManageError(f"client registry not found: {path} (use --registry or "
                              f"CREDENZA_CLIENT_REGISTRY_FILE to name it)")
        log.debug(f"{path} does not exist; starting a new registry document")
        return {"version": NEW_REGISTRY_VERSION, "clients": {}}
    except json.JSONDecodeError as ex:
        raise ManageError(f"client registry {path} is not valid JSON: {ex}")
    if not isinstance(doc, dict) or not isinstance(doc.get("clients"), dict):
        raise ManageError(f"client registry {path} has no 'clients' object")
    log.debug(f"loaded {path}: version {doc.get('version')!r}, {len(doc['clients'])} clients")
    return doc


def save_document(path: str, doc: dict) -> None:
    """Validate and atomically write the registry document.

    The new content is written to a temporary file next to the registry and validated
    with the server's own loader before it replaces the registry, so the registry file
    never holds content the server would reject (a server reloading the registry, see
    CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL, could otherwise see it). The temporary
    file is created with mode 0600, since the registry may hold secrets, and is removed
    on any failure. The previous content is kept in <registry>.bak. The file's mode,
    and its owner when run as root, are carried over, so the server can still read a
    file edited by another account; a new registry gets the umask's default mode. A
    symlinked registry is written through the link to its target.
    """
    target = os.path.realpath(path)
    existing = None
    try:
        existing = os.stat(target)
    except FileNotFoundError:
        pass

    directory = os.path.dirname(target)
    if not os.path.isdir(directory):
        raise ManageError(f"directory does not exist: {directory}")

    fd, tmp = tempfile.mkstemp(dir=directory, prefix=os.path.basename(target) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())

        log.debug(f"wrote {tmp}; validating with load_client_registry()")
        try:
            validated = load_client_registry(tmp, missing_ok=False)
        except Exception as ex:
            log.debug("registry validation failed", exc_info=True)
            raise ManageError(f"refusing to write {path}: the result fails registry validation: {ex}")
        log.debug(f"validation passed: {len(validated.clients)} clients")

        mode = (existing.st_mode & 0o7777) if existing is not None else default_file_mode()
        os.chmod(tmp, mode)
        log.debug(f"mode {oct(mode)}")
        if existing is not None:
            if sys.platform != "win32" and os.geteuid() == 0:
                os.chown(tmp, existing.st_uid, existing.st_gid)
                log.debug(f"carried over owner {existing.st_uid}:{existing.st_gid}")
            shutil.copy2(target, target + ".bak")
            log.debug(f"previous content saved to {target}.bak")

        os.replace(tmp, target)
        tmp = None
        _written.append(target)
        log.debug(f"replaced {target}")
    finally:
        if tmp is not None and os.path.exists(tmp):
            os.unlink(tmp)


def get_entry(doc: dict, client_id: str) -> dict:
    entry = doc["clients"].get(client_id)
    if entry is None:
        raise ManageError(f"no such client: {client_id}")
    if not isinstance(entry, dict):
        raise ManageError(f"client entry for {client_id} is not an object")
    return entry


# commands

def parse_grant_types(value) -> list:
    """Validate grant type names (short or URN form); return them in registry short form."""
    names = []
    for item in (value if isinstance(value, list) else split_list(value)):
        try:
            grant = GrantType(str(item).strip())
        except ValueError:
            grant = None
        short = next((name for name, g in SUPPORTED_GRANT_TYPES.items() if g == grant), None)
        if short is None:
            raise ManageError(f"unsupported grant type {item!r}; supported: {', '.join(SUPPORTED_GRANT_TYPES)}")
        if short not in names:
            names.append(short)
    if not names:
        raise ManageError("at least one grant type is required")
    return names


def grant_names(entry: dict) -> list:
    """The entry's grants in short form, without raising for unknown ones."""
    names = []
    for item in entry.get("allowed_grant_types") or []:
        try:
            names.extend(parse_grant_types([item]))
        except ManageError:
            pass
    return names


def check_grants_for_client(entry: dict, *, refuse: bool) -> None:
    """Check the client's grants against its other settings.

    Refused when the command set the settings involved (refuse=True), and only warned
    about otherwise, so an existing entry that already has the problem stays editable:
    - an unsupported grant type;
    - a public client with client_credentials (the server answers 500, finding no
      adapter to authenticate the client with);
    - a client_credentials client with no allowed resources (the server answers 500).
    Always only warned about:
    - a public client with token_exchange, which the server allows without any client
      authentication, so anyone holding a user's token can exchange it as this client;
    - authorization_code without redirect URIs, token_exchange without targets.
    """
    def problem(message):
        if refuse:
            raise ManageError(message)
        log.warning(f"{message} (left as it is)")

    grants = entry.get("allowed_grant_types") or []
    if not grants:
        return
    try:
        names = parse_grant_types(grants)
    except ManageError as ex:
        problem(str(ex))
        names = grant_names(entry)
    public = bool(entry.get("public"))
    if public:
        dead = [g for g in names if SUPPORTED_GRANT_TYPES[g] in CONFIDENTIAL_ONLY_GRANTS]
        if dead:
            problem(f"a public client cannot use {', '.join(dead)}: that grant authenticates the client")
        if "token_exchange" in names:
            log.warning("a public client's token exchanges are not authenticated: anyone holding a user's token "
                        "can exchange it as this client")
    if "client_credentials" in names and not entry.get("allowed_resources"):
        problem("client_credentials needs at least one allowed resource; without one the server answers 500")
    if "authorization_code" in names and not entry.get("allowed_redirect_uris"):
        log.warning("authorization_code needs allowed_redirect_uris (--redirect-uris); without any, /authorize "
                    "refuses the client")
    if "token_exchange" in names and not entry.get("allowed_token_exchange_targets"):
        log.warning("token_exchange needs allowed_token_exchange_targets (--token-exchange-targets); without any, "
                    "every exchange is refused")


def check_adapter_presence(entry: dict) -> None:
    """A client that is not public must have an adapter; the server answers 500 for
    every grant otherwise. Warned about only: only hand edits can produce it."""
    if not entry.get("public") and not isinstance(entry.get("adapter"), dict):
        log.warning("the client is neither public nor has an adapter: every grant it requests fails with a "
                    "server error (left as it is; use client update --public or --adapter)")


def check_auth_methods(entry: dict) -> None:
    """allowed_auth_methods must be methods the client's adapter implements (compared
    case-insensitively, as the adapters do); the client_secret adapter otherwise fails
    each request with a server error."""
    methods = entry.get("allowed_auth_methods")
    if not methods:
        return
    if not isinstance(methods, list):
        raise ManageError("allowed_auth_methods must be a JSON list")
    if entry.get("public") or not isinstance(entry.get("adapter"), dict):
        raise ManageError("allowed_auth_methods applies only to a client with an adapter")
    adapter_class = list_adapters().get(adapter_name(entry) or "")
    supported = getattr(adapter_class, "SUPPORTED_AUTH_METHODS", None)
    if supported is not None:
        known = {m.lower() for m in supported}
        unknown = [m for m in methods if str(m).strip().lower() not in known]
        if unknown:
            raise ManageError(f"the {adapter_name(entry)} adapter does not implement {', '.join(unknown)}; "
                              f"it supports {', '.join(supported)}")


def _lifetime(entry: dict, key: str):
    """A lifetime field as an int, as the server reads it (int() of the value), or None."""
    value = entry.get(key)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ManageError(f"{key} is {value!r}, not a number of seconds")


def check_lifetimes(entry: dict) -> None:
    """Check a client_credentials client's lifetimes against each other and the server's
    ceiling. The server applies these fields only to client_credentials sessions, so
    other clients are not checked.

    An explicit absolute lifetime shorter than the idle TTL is refused: the entry
    contradicts itself. Anything the server would cap is reported: an absolute
    lifetime above the ceiling (a warning), and an idle TTL longer than the absolute
    lifetime the server will apply (a note; the server shortens the idle TTL and
    expires_in to match, so tokens stay honest).
    """
    if "client_credentials" not in grant_names(entry):
        return
    idle = _lifetime(entry, "max_session_ttl_seconds") or DEFAULT_CLIENT_AUTH_MAX_SESSION_TTL
    absolute = _lifetime(entry, "absolute_session_lifetime_seconds")
    if absolute is not None and absolute < idle:
        raise ManageError(f"absolute lifetime ({absolute} s) is shorter than the idle TTL ({idle} s); "
                          f"set them so the absolute lifetime is at least the idle TTL")
    ceiling = server_ceiling()
    source = "CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"
    if absolute is not None and absolute > ceiling:
        log.warning(f"absolute lifetime {absolute} s is above the server's ceiling ({ceiling} s, {source}): "
                    f"the server ends these sessions at {ceiling} s")
    effective = min(absolute or ceiling, ceiling)
    if idle > effective:
        log.info(f"note: idle TTL {idle} s is longer than the absolute lifetime the server will apply "
                 f"({effective} s, {source}); the server shortens the idle TTL and expires_in to {effective} s")


def parse_claims(value: str) -> dict:
    claims = parse_json(value, "--claims")
    if not isinstance(claims, dict):
        raise ManageError("--claims must be a JSON object")
    return claims


def parse_adapter_config(value) -> dict:
    """Parse --adapter-config: extra keys for the adapter block, never secret material."""
    if value is None:
        return {}
    config = parse_json(value, "--adapter-config")
    if not isinstance(config, dict):
        raise ManageError("--adapter-config must be a JSON object")
    for key in ("name", "adapter_name"):
        if key in config:
            raise ManageError(f"--adapter-config must not set {key!r}; use --adapter")
    secret_keys = [k for k in SECRET_ADAPTER_KEYS if k in config]
    if secret_keys:
        raise ManageError(f"--adapter-config must not carry secrets ({', '.join(secret_keys)}); "
                          f"use --secret, or let one be generated")
    return config


def adapter_name(entry: dict):
    adapter = entry.get("adapter")
    if isinstance(adapter, dict):
        return adapter.get("name") or adapter.get("adapter_name")
    return None


def make_adapter(name: str, config: dict, secret_arg):
    """Build an adapter block. For client_secret, return the secret too (generated
    when not supplied) so the caller can print it; other adapters take no secret."""
    if name not in list_adapters():
        raise ManageError(f"unknown adapter {name!r}; registered: {', '.join(sorted(list_adapters()))}")
    block = {"name": name}
    block.update(config)
    if name != CLIENT_SECRET_ADAPTER:
        if secret_arg is not None:
            raise ManageError(f"--secret applies only to the {CLIENT_SECRET_ADAPTER} adapter")
        return block, None
    secret = secret_arg if secret_arg is not None else generate_secret()
    block["client_secret_hash"] = hash_secret(secret)
    return block, secret


def resolve_defaults(allowed_arg, defaults_arg, *, fallback):
    """Return (allowed, defaults) for client add: defaults follow allowed unless given."""
    allowed = split_list(allowed_arg) if allowed_arg is not None else list(fallback)
    defaults = split_list(defaults_arg) if defaults_arg is not None else list(allowed)
    return allowed, defaults


def apply_flow_options(entry: dict, args) -> None:
    """Options for the settings that particular grants and features depend on.

    A list option given as '' clears the field.
    """
    for option, field in (("redirect_uris", "allowed_redirect_uris"),
                          ("token_exchange_targets", "allowed_token_exchange_targets"),
                          ("auth_methods", "allowed_auth_methods")):
        value = getattr(args, option)
        if value is None:
            continue
        values = split_list(value)
        if field == "allowed_auth_methods":
            # the adapters compare methods case-insensitively; store them as they compare
            values = [v.lower() for v in values]
        if values:
            entry[field] = values
        else:
            entry.pop(field, None)
    if args.require_consent is not None:
        if args.require_consent:
            entry["require_consent"] = True
        else:
            entry.pop("require_consent", None)
    if args.consent_display_name is not None:
        if args.consent_display_name:
            entry["consent_display_name"] = args.consent_display_name
        else:
            entry.pop("consent_display_name", None)


def cmd_add_client(args) -> int:
    path = registry_path(args)
    doc = load_document(path, create=True)
    created_file = not os.path.exists(path)
    if args.client_id in doc["clients"]:
        raise ManageError(f"client already exists: {args.client_id}")

    if args.public and (args.adapter is not None or args.adapter_config is not None
                        or args.secret is not None or args.secret_file is not None):
        raise ManageError("--public clients have no adapter: --adapter, --adapter-config, --secret and "
                          "--secret-file do not apply")
    grants = parse_grant_types(args.grant_types) if args.grant_types is not None else (
        ["device_code"] if args.public else ["client_credentials"])
    given_secret = supplied_secret(args)

    claims = parse_claims(args.claims) if args.claims is not None else None
    resources, default_resources = resolve_defaults(args.resources, args.default_resources,
                                                    fallback=[server_default_resource()])
    scopes, default_scopes = resolve_defaults(args.scopes, args.default_scopes, fallback=[])

    entry = {}
    if args.desc is not None:
        entry["desc"] = args.desc
    if args.realm is not None:
        entry["realm"] = args.realm
    if args.disabled:
        entry["enabled"] = False
    secret = None
    if args.public:
        entry["public"] = True
    else:
        name = args.adapter or CLIENT_SECRET_ADAPTER
        entry["adapter"], secret = make_adapter(name, parse_adapter_config(args.adapter_config), given_secret)
    entry["allowed_grant_types"] = grants
    entry["allowed_resources"] = resources
    entry["default_resources"] = default_resources
    entry["allowed_scopes"] = scopes
    entry["default_scopes"] = default_scopes
    if args.max_session_ttl is not None:
        entry["max_session_ttl_seconds"] = args.max_session_ttl
    if args.absolute_lifetime is not None:
        entry["absolute_session_lifetime_seconds"] = args.absolute_lifetime
    if claims is not None:
        entry["additional_claims"] = claims
    apply_flow_options(entry, args)
    check_grants_for_client(entry, refuse=True)
    check_auth_methods(entry)
    check_lifetimes(entry)

    now = utc_now()
    entry["created_at"] = now
    if secret is not None:
        entry["secret_rotated_at"] = now
    log.debug(f"new client {args.client_id}: "
              f"auth={'public' if args.public else adapter_name(entry)} grants={grants} "
              f"resources={resources} default_resources={default_resources} "
              f"scopes={scopes} default_scopes={default_scopes} "
              f"claims={sorted(claims) if claims else []} "
              f"secret={'-' if secret is None else ('supplied' if given_secret is not None else 'generated')}")

    doc["clients"][args.client_id] = entry
    save_document(path, doc)
    if created_file:
        log.info(f"created new client registry {path}")
    log.info(f"added client {args.client_id} to {path}")
    if secret is not None and given_secret is None:
        print(secret)
    return 0


def _update_pair(entry: dict, allowed_key: str, defaults_key: str, allowed_arg, defaults_arg) -> None:
    """Apply --resources/--default-resources (or the scope pair) to an existing entry.

    A new allowed list carries the defaults along only if they were equal to the old
    allowed list; defaults that were set apart stay as they are, and validation
    refuses them if they are no longer a subset.
    """
    if allowed_arg is not None:
        old_allowed = entry.get(allowed_key) or []
        follows = (entry.get(defaults_key) or []) == old_allowed
        entry[allowed_key] = split_list(allowed_arg)
        if defaults_arg is None and follows:
            entry[defaults_key] = list(entry[allowed_key])
    if defaults_arg is not None:
        entry[defaults_key] = split_list(defaults_arg)


def cmd_update(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)

    # value options: None when not given; --public: False when not given;
    # --require-consent/--no-require-consent: None when not given
    options = ("desc", "realm", "resources", "default_resources", "scopes", "default_scopes",
               "max_session_ttl", "absolute_lifetime", "grant_types", "claims",
               "redirect_uris", "token_exchange_targets", "auth_methods", "consent_display_name",
               "adapter", "adapter_config", "secret", "secret_file")
    given = [o for o in options if getattr(args, o) is not None]
    if args.public:
        given.append("public")
    if args.require_consent is not None:
        given.append("require_consent")
    if not given:
        raise ManageError("nothing to update; give at least one option")
    secret_given = args.secret is not None or args.secret_file is not None
    if args.public and (args.adapter is not None or args.adapter_config is not None or secret_given):
        raise ManageError("--public clients have no adapter: --adapter, --adapter-config, --secret and "
                          "--secret-file do not apply")
    if secret_given and args.adapter is None:
        raise ManageError("use client rotate-secret to rotate a secret; --secret and --secret-file apply "
                          "with --adapter")
    given_secret = supplied_secret(args)

    if args.desc is not None:
        entry["desc"] = args.desc
    if args.realm is not None:
        entry["realm"] = args.realm
    _update_pair(entry, "allowed_resources", "default_resources", args.resources, args.default_resources)
    _update_pair(entry, "allowed_scopes", "default_scopes", args.scopes, args.default_scopes)
    if args.max_session_ttl is not None:
        entry["max_session_ttl_seconds"] = args.max_session_ttl
    if args.absolute_lifetime is not None:
        entry["absolute_session_lifetime_seconds"] = args.absolute_lifetime
    if args.grant_types is not None:
        entry["allowed_grant_types"] = parse_grant_types(args.grant_types)
    if args.claims is not None:
        entry["additional_claims"] = parse_claims(args.claims)
    apply_flow_options(entry, args)

    secret = None
    if args.public:
        entry.pop("adapter", None)
        entry.pop("secret_rotated_at", None)
        entry["public"] = True
    elif args.adapter is not None:
        entry["adapter"], secret = make_adapter(args.adapter, parse_adapter_config(args.adapter_config),
                                                given_secret)
        entry.pop("public", None)
        if secret is not None:
            entry["secret_rotated_at"] = utc_now()
        else:
            entry.pop("secret_rotated_at", None)
    elif args.adapter_config is not None:
        adapter = entry.get("adapter")
        if not isinstance(adapter, dict):
            raise ManageError(f"client {args.client_id} has no adapter to configure; use --adapter")
        adapter.update(parse_adapter_config(args.adapter_config))

    # refuse a problem only if this command set the settings involved; an entry that
    # already had it is still editable
    check_grants_for_client(entry, refuse=(args.grant_types is not None or args.public
                                           or args.resources is not None))
    check_adapter_presence(entry)
    check_auth_methods(entry)
    check_lifetimes(entry)

    save_document(path, doc)
    log.info(f"updated client {args.client_id} in {path}")
    if secret is not None and given_secret is None:
        print(secret)
    return 0


def cmd_set_field(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    _check_settable(args.field)
    value = parse_json(args.json_value, "field value")
    _check_field_type(args.field, value)
    entry[args.field] = value
    _check_entry_rules(entry, args.field)
    save_document(path, doc)
    log.info(f"set {args.field} on client {args.client_id} in {path}")
    return 0


def cmd_unset_field(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    _check_settable(args.field)
    if args.field not in entry:
        log.info(f"{args.field} is not set on client {args.client_id}")
        return 0
    del entry[args.field]
    _check_entry_rules(entry, args.field)
    save_document(path, doc)
    log.info(f"removed {args.field} from client {args.client_id} in {path}")
    return 0


def _check_settable(field: str) -> None:
    if field == "adapter":
        raise ManageError("adapter is changed with client update --adapter/--adapter-config/--public, "
                          "and its secret with client rotate-secret")
    if field == "public":
        raise ManageError("public is changed with client update --public (which removes the adapter) or "
                          "--adapter (which sets one), so it always matches the client's authentication")
    if field in METADATA_FIELDS:
        raise ManageError(f"{field} is maintained by {PROG}")
    if field not in SETTABLE_FIELDS:
        raise ManageError(f"unknown client field {field!r}; known fields: {', '.join(SETTABLE_FIELDS)}")


def _check_field_type(field: str, value) -> None:
    """Refuse a JSON value of the wrong type: the server's loader applies bool() and
    list() to some fields, which would silently change its meaning."""
    expected = FIELD_TYPES[field]
    if expected == "string":
        ok = isinstance(value, str)
    elif expected == "boolean":
        ok = isinstance(value, bool)
    elif expected == _STR_LIST:
        ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
    elif expected == "object":
        ok = isinstance(value, dict)
    elif expected == "object of strings":
        ok = isinstance(value, dict) and all(isinstance(v, str) for v in value.values())
    elif expected == "positive integer":
        ok = isinstance(value, int) and not isinstance(value, bool) and value > 0
    else:  # pragma: no cover - FIELD_TYPES uses only the types above
        ok = True
    if not ok:
        raise ManageError(f"{field} must be a JSON {expected}, got {json.dumps(value)}")


def _check_entry_rules(entry: dict, field: str) -> None:
    """The checks client add and update apply, for a field changed by set-field/unset-field."""
    if field == "allowed_grant_types" and field in entry:
        entry[field] = parse_grant_types(entry[field])
    check_grants_for_client(entry, refuse=field in ("allowed_grant_types", "allowed_resources"))
    if field == "allowed_auth_methods":
        check_auth_methods(entry)
    if field in ("max_session_ttl_seconds", "absolute_session_lifetime_seconds"):
        check_lifetimes(entry)


def cmd_secret_generate(args) -> int:
    """Print a new client secret and its registry form, as JSON."""
    secret = generate_secret()
    print(json.dumps({"client_secret": secret, "client_secret_hash": hash_secret(secret)}))
    return 0


def cmd_secret_hash(args) -> int:
    """Print the registry form of a client secret, for registries generated at deploy time."""
    if args.secret is not None:
        secret = args.secret
    elif args.secret_file is not None:
        secret = read_secret_file(args.secret_file)
    else:
        secret = getpass.getpass("client secret: ")
        if getpass.getpass("again: ") != secret:
            raise ManageError("the two entries differ")
    if not secret:
        raise ManageError("the secret is empty")
    print(hash_secret(secret))
    return 0


def cmd_del_client(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    get_entry(doc, args.client_id)
    del doc["clients"][args.client_id]
    save_document(path, doc)
    log.info(f"deleted client {args.client_id} from {path}")
    return 0


def _set_enabled(args, enabled: bool) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    state = "enabled" if enabled else "disabled"
    if bool(entry.get("enabled", True)) == enabled:
        log.info(f"client {args.client_id} is already {state}")
        return 0
    if enabled:
        # absent means enabled; drop the key rather than writing the default
        entry.pop("enabled", None)
    else:
        entry["enabled"] = False
    save_document(path, doc)
    log.info(f"client {args.client_id} {state} in {path}")
    return 0


def cmd_enable(args) -> int:
    return _set_enabled(args, True)


def cmd_disable(args) -> int:
    return _set_enabled(args, False)


def cmd_disable_and_revoke(args) -> int:
    """client disable, and with --revoke-sessions also end the client's live sessions,
    once the server has seen the disable (the change is waited out as --wait does)."""
    if args.revoke_sessions:
        check_revoke_after_disable(args)
        args.wait = True
    result = locked(cmd_disable)(args)
    if result == 0 and args.revoke_sessions:
        revoke_sessions("client", args.client_id, client=args.client_id)
    return result


def cmd_set_claim(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    value = parse_json(args.json_value, "claim value")
    claims = entry.get("additional_claims")
    if claims is None:
        claims = entry["additional_claims"] = {}
    elif not isinstance(claims, dict):
        raise ManageError(f"additional_claims for {args.client_id} is not an object")
    claims[args.key] = value
    save_document(path, doc)
    log.info(f"set claim {args.key} on client {args.client_id} in {path}")
    return 0


def cmd_unset_claim(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    claims = entry.get("additional_claims")
    if not isinstance(claims, dict) or args.key not in claims:
        log.info(f"claim {args.key} is not set on client {args.client_id}")
        return 0
    del claims[args.key]
    if not claims:
        del entry["additional_claims"]
    save_document(path, doc)
    log.info(f"removed claim {args.key} from client {args.client_id} in {path}")
    return 0


def cmd_secret(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    adapter = entry.get("adapter")
    if not isinstance(adapter, dict) or (adapter.get("name") or adapter.get("adapter_name")) != CLIENT_SECRET_ADAPTER:
        raise ManageError(f"client {args.client_id} does not use the {CLIENT_SECRET_ADAPTER} adapter")

    if args.secret_file is not None and args.new_secret is not None:
        raise ManageError("give the new secret either as an argument or with --secret-file, not both")
    cc_file = args.client_credentials_file
    targeted = bool(cc_file or args.secret_out or args.export)
    if args.export and not args.hostname:
        raise ManageError("--export needs --hostname: the bundle names the host the robot works with")
    if (args.hostname or args.token_url) and not args.export:
        raise ManageError("--hostname and --token-url apply to --export")
    if args.owner and not (cc_file or args.secret_out):
        raise ManageError("--owner applies to files written with --client-credentials-file or --secret-out")
    if cc_file:
        # Check the target before changing the registry, as the write will see it: a
        # rotation that leaves any of the client's robots with the old secret breaks that
        # robot at its next renewal, so it is refused while nothing has changed yet.
        hosts = read_client_credentials_file(cc_file)["hosts"]
        entries = [e for e in hosts.values() if isinstance(e, dict) and e.get("client_id") == args.client_id]
        if not entries:
            raise ManageError(f"no entry for {args.client_id} in {cc_file}")
        uncovered = sorted({e["client_secret_file"] for e in entries if "client_secret_file" in e
                            and not (args.secret_out and same_file(e["client_secret_file"], args.secret_out))})
        if uncovered:
            raise ManageError(f"{args.client_id}'s entries in {cc_file} read the secret from "
                              f"{', '.join(uncovered)}; add --secret-out {uncovered[0]} so it is updated too")
    resolve_owner(args.owner)  # refuse a bad --owner before changing anything

    if args.secret_file is not None:
        generated, secret = False, read_secret_file(args.secret_file)
    else:
        generated = args.new_secret in (None, "random")
        secret = generate_secret() if generated else args.new_secret
    # the hash replaces any plaintext secret or explicit hash scheme the entry had
    adapter.pop("client_secret", None)
    adapter.pop("client_secret_hash_scheme", None)
    adapter["client_secret_hash"] = hash_secret(secret)
    entry["secret_rotated_at"] = utc_now()
    save_document(path, doc)
    log.info(f"rotated the secret of client {args.client_id} in {path}")
    if targeted:
        try:
            rotate_secret_targets(args, secret, args.client_id, entry)
        except Exception as ex:
            raise ManageError(f"the registry has the new secret, but writing it for the robot failed ({ex}); "
                              f"the robot's copy is now stale: run rotate-secret again with the same target")
        log.info("a running robot picks up the new secret at its next renewal")
    elif generated:
        print(secret)
    return 0


def _claim_keys(entry: dict) -> str:
    claims = entry.get("additional_claims")
    return ",".join(sorted(claims)) if isinstance(claims, dict) and claims else "-"


def _grants(entry: dict) -> str:
    """The entry's grant types by short name, comma-separated; a grant the tool does not
    know is shown as written."""
    grants = entry.get("allowed_grant_types")
    names = []
    for item in grants if isinstance(grants, list) else []:
        try:
            grant = GrantType(str(item).strip())
        except ValueError:
            grant = None
        names.append(next((name for name, g in SUPPORTED_GRANT_TYPES.items() if g == grant), str(item)))
    return ",".join(names) or "-"


def cmd_list(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    header = ["client_id", "auth", "grants", "enabled", "created_at", "secret_rotated_at",
              "idle_ttl", "absolute_lifetime", "claims"]
    if args.long:
        # desc last: it is free text, so it cannot push the other columns out of line
        header += ["realm", "desc"]
    rows = []
    for client_id, entry in sorted(doc["clients"].items()):
        entry = entry if isinstance(entry, dict) else {}

        def field(key):
            value = entry.get(key)
            return "-" if value is None else str(value)

        row = [
            client_id,
            "public" if entry.get("public") else (adapter_name(entry) or "-"),
            _grants(entry),
            "yes" if entry.get("enabled", True) else "no",
            field("created_at"),
            field("secret_rotated_at"),
            field("max_session_ttl_seconds"),
            field("absolute_session_lifetime_seconds"),
            _claim_keys(entry),
        ]
        if args.long:
            row += [field("realm"), " ".join(field("desc").split())]
        rows.append(row)
    widths = [max(len(r[i]) for r in [header] + rows) for i in range(len(header))]
    for row in [header] + rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    return 0


def redact(entry: dict) -> dict:
    """Copy of a client entry with every secret value replaced by a marker."""
    shown = json.loads(json.dumps(entry))
    adapter = shown.get("adapter")
    if isinstance(adapter, dict):
        if "client_secret_hash" in adapter:
            adapter["client_secret_hash"] = "<hash present>"
        if "client_secret" in adapter:
            adapter["client_secret"] = "<plaintext secret present>"
    return shown


def cmd_show(args) -> int:
    path = registry_path(args)
    doc = load_document(path)
    entry = get_entry(doc, args.client_id)
    print(json.dumps({args.client_id: redact(entry)}, indent=2, ensure_ascii=False))
    return 0


# mint: client_credentials tokens and the files clients read them from

def default_token_url(hostname: str) -> str:
    return f"https://{hostname}/authn/token"


def read_secret(args) -> str:
    if args.secret is not None:
        log.debug("client secret from --secret")
        return args.secret
    if args.secret_file is not None:
        return read_secret_file(args.secret_file)
    log.debug("client secret from prompt")
    return getpass.getpass(f"client secret for {args.client_id}: ")


def request_token(token_url: str, client_id: str, secret: str, *,
                  resources=(), scopes=(), ttl=None) -> dict:
    """Run the client_credentials grant against the token endpoint; return the response JSON."""
    form = [("grant_type", GrantType.CLIENT_CREDENTIALS.value)]
    form += [("resource", r) for r in resources]
    if scopes:
        form.append(("scope", " ".join(scopes)))
    if ttl is not None:
        form.append(("requested_ttl_seconds", str(ttl)))
    # the form carries no secret (that goes in the Authorization header), so it can be logged
    log.debug(f"POST {token_url} as {client_id} (client_secret_basic): {form}")
    try:
        resp = requests.post(token_url, data=form, auth=(client_id, secret), timeout=TOKEN_REQUEST_TIMEOUT)
    except requests.RequestException as ex:
        log.debug("token request failed", exc_info=True)
        raise ManageError(f"token request to {token_url} failed: {ex}")
    try:
        body = resp.json()
    except ValueError:
        body = None
    log.debug(f"token endpoint answered HTTP {resp.status_code}"
              + (f", expires_in={body.get('expires_in')}" if isinstance(body, dict) and resp.status_code == 200 else ""))
    if resp.status_code != 200:
        detail = ""
        if isinstance(body, dict):
            detail = ": " + " ".join(str(body[k]) for k in ("error", "message", "error_description") if body.get(k))
        raise TokenRequestError(f"token request to {token_url} failed with HTTP {resp.status_code}{detail}",
                                status=resp.status_code)
    if not isinstance(body, dict) or not body.get("access_token"):
        raise ManageError(f"token response from {token_url} has no access_token")
    return body


def make_dirs_owned(directory: str, owner) -> None:
    """Create a directory (mode 0750) and any missing parents; with owner (uid, gid),
    hand each directory created to that account."""
    missing = []
    current = directory
    while not os.path.isdir(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    os.makedirs(directory, mode=0o750, exist_ok=True)
    if owner is not None and sys.platform != "win32":
        for created in reversed(missing):
            os.chown(created, *owner)
            log.debug(f"gave {created} to {owner[0]}:{owner[1]}")


def replace_private_file(path: str, write, *, owner=None) -> None:
    """Atomically replace a file holding credentials.

    write(tmp_path) fills a temporary file next to the target, created with mode 0600
    so the credentials are never readable by others, even while being written. The
    result keeps mode 0600 and, when run as root, an existing file's owner, so that
    `sudo credenza-manage ...` does not take the file away from the account (a robot
    daemon) that reads it. With owner (uid, gid), a file that did not exist, and any
    directories created for it, go to that account (--owner). A symlink is written
    through to its target, and the temporary file is removed on any failure.
    """
    target = os.path.realpath(path)
    directory = os.path.dirname(target)
    make_dirs_owned(directory, owner)
    try:
        existing = os.stat(target)
    except FileNotFoundError:
        existing = None
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=os.path.basename(target) + ".", suffix=".tmp")
    os.close(fd)
    try:
        write(tmp)
        os.chmod(tmp, 0o600)
        if existing is not None and sys.platform != "win32" and os.geteuid() == 0:
            os.chown(tmp, existing.st_uid, existing.st_gid)
            log.debug(f"kept owner {existing.st_uid}:{existing.st_gid} of {target}")
        elif existing is None and owner is not None and sys.platform != "win32":
            os.chown(tmp, *owner)
            log.debug(f"gave {target} to {owner[0]}:{owner[1]}")
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None and os.path.exists(tmp):
            os.unlink(tmp)


def write_private_file(path: str, text: str, *, owner=None) -> None:
    """Atomically write a file holding credentials, with mode 0600 (replace_private_file)."""
    def write(tmp):
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    replace_private_file(path, write, owner=owner)


def cookie_domain(hostname: str) -> str:
    """The cookie domain for a host[:port]: the host without the port, and without the
    brackets of an IPv6 literal ("[::1]:8443" -> "::1")."""
    if hostname.startswith("["):
        end = hostname.find("]")
        return hostname[1:end] if end > 0 else hostname.strip("[]")
    return hostname.split(":", 1)[0]


def read_json_file(path: str, what: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as ex:
        raise ManageError(f"cannot read {what} {path}: {ex}")
    if not isinstance(data, dict):
        raise ManageError(f"{what} {path} is not a JSON object")
    return data


def update_in_place(path: str, update, *, what: str, owner=None) -> None:
    """Read-modify-write a JSON file in place, under an exclusive lock on the file itself.

    This is the protocol for deriva-py's credential file: every deriva-py, old or new,
    locks that file itself and rewrites it in place, so a writer that replaced it, or
    locked a sidecar, would not exclude them. update(data) changes the parsed object, or
    raises to leave the file as it was. The file keeps mode 0600 and its owner; one that
    did not exist is created with mode 0600 and, with owner (uid, gid), given to that
    account. The lock is fcntl.flock, the same lock deriva-py's portalocker takes on
    POSIX; on other platforms there is no locking.
    """
    try:
        import fcntl  # POSIX only
    except ImportError:
        fcntl = None
    target = os.path.realpath(path)
    make_dirs_owned(os.path.dirname(target), owner)
    try:
        fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        fd = os.open(target, os.O_RDWR)
        created = False
    try:
        with os.fdopen(fd, "r+", encoding="utf-8", newline="\n") as fh:
            if created and owner is not None and sys.platform != "win32":
                os.fchown(fh.fileno(), *owner)
                log.debug(f"gave {target} to {owner[0]}:{owner[1]}")
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                log.debug(f"locked {target}")
            text = fh.read()
            try:
                data = json.loads(text) if text.strip() else {}
            except json.JSONDecodeError as ex:
                raise ManageError(f"cannot read {what} {path}: {ex}")
            if not isinstance(data, dict):
                raise ManageError(f"{what} {path} is not a JSON object")
            update(data)
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
            if sys.platform != "win32":
                os.fchmod(fh.fileno(), 0o600)
    except BaseException:
        if created:
            os.unlink(target)
        raise


def holds_login(entry) -> bool:
    """Whether a deriva-py credential file host entry holds a person's login: a cookie
    (a legacy login), or a bearer-token not marked as a service token (a device login,
    or an older entry with no auth_type)."""
    if not isinstance(entry, dict):
        return False
    return "cookie" in entry or ("bearer-token" in entry and entry.get("auth_type") != "service")


def login_replacement_refused(path: str, hostname: str) -> str:
    return (f"{path} holds a login for {hostname}; the token would replace it, and that login's session would "
            f"stay live until it expires. Log out first, write to another file, or add --replace")


def merge_deriva_credential(path: str, hostname: str, token: str, *, owner=None, protect_login=False) -> None:
    """Write the token into a deriva-py credential file entry for hostname.

    The entry is the one deriva-py's own service-login writes: a bearer-token with
    auth_type "service". A cookie entry in that file is a person's legacy login, so a
    minted token is never written as one. Only the token keys are replaced: other
    hosts, and any other keys in hostname's entry, are left in place.

    Replacing a person's login (holds_login) is refused with protect_login (deriva-py's
    default credential file, unless --replace), and otherwise warned about: that login
    is lost, and its session, issued to another client, stays live until it expires.
    """
    def update(creds):
        log.debug(f"credential file {path}: " + (f"{len(creds)} host entries" if creds else "new"))
        entry = creds.get(hostname)
        if holds_login(entry):
            if protect_login:
                raise ManageError(login_replacement_refused(path, hostname))
            log.warning(f"replacing the login for {hostname} in {path}; its session stays live until it expires")
        entry = dict(entry) if isinstance(entry, dict) else {}
        for key in ("bearer-token", "cookie", "auth_type"):
            entry.pop(key, None)
        kept = sorted(entry)
        if kept:
            log.debug(f"keeping other keys in the {hostname} entry: {kept}")
        entry["bearer-token"] = token
        entry["auth_type"] = "service"
        creds[hostname] = entry
    update_in_place(path, update, what="credential file", owner=owner)


def merge_cookiejar(path: str, hostname: str, token: str, *, cookie_name: str, owner=None,
                    expires_in=None, secure: bool = True) -> None:
    """Write the token as a cookie into a Netscape-format cookie file (curl -b, requests)."""
    jar = http.cookiejar.MozillaCookieJar()
    if os.path.exists(path):
        try:
            jar.load(path, ignore_discard=True, ignore_expires=True)
        except (OSError, http.cookiejar.LoadError) as ex:
            raise ManageError(f"cannot read cookie file {path}: {ex}")
    domain = cookie_domain(hostname)
    expires = int(time.time()) + int(expires_in) if expires_in else None
    log.debug(f"cookie file {path}: {len(jar)} existing cookies; setting {cookie_name} for domain {domain} "
              f"(secure={secure}, expires={expires})")
    jar.set_cookie(http.cookiejar.Cookie(
        version=0, name=cookie_name, value=token,
        port=None, port_specified=False,
        domain=domain, domain_specified=False, domain_initial_dot=False,
        path="/", path_specified=True,
        secure=secure, expires=expires, discard=expires is None,
        comment=None, comment_url=None, rest={},
    ))
    # MozillaCookieJar.save() opens the file by name; the temporary file already exists
    # with mode 0600, so the cookie is never written with the umask's mode
    replace_private_file(path, lambda tmp: jar.save(tmp, ignore_discard=True, ignore_expires=True), owner=owner)


def cmd_mint(args) -> int:
    if args.owner and not (args.deriva_cred or args.cookiejar):
        raise ManageError("--owner applies to files written with --deriva-cred or --cookiejar")
    if args.replace and not args.deriva_cred:
        raise ManageError("--replace applies to --deriva-cred")
    owner_info = resolve_owner(args.owner)  # refuse a bad --owner before getting a token
    owner = owner_info[:2] if owner_info else None
    protect_login = False
    if args.deriva_cred:
        # A person's login in deriva-py's default credential file (the current user's, or
        # --owner's) is replaced only with --replace. Checked here too, so the refusal
        # comes before a token is minted; the write checks again under the file's lock.
        defaults = [default_deriva_credential_file()]
        if owner_info:
            defaults.append(default_deriva_credential_file(owner_info[2]))
        protect_login = not args.replace and any(same_file(args.deriva_cred, d) for d in defaults)
        if protect_login and holds_login(read_json_file(args.deriva_cred, "credential file").get(args.hostname)):
            raise ManageError(login_replacement_refused(args.deriva_cred, args.hostname))
    if args.cookiejar and not args.cookie_name:
        args.cookie_name = server_cookie_name()
        log.debug(f"cookie name {args.cookie_name!r} from the server configuration")
    token_url = args.token_url or default_token_url(args.hostname)
    secret = read_secret(args)
    body = request_token(token_url, args.client_id, secret,
                         resources=args.resource or (), scopes=args.scope or (), ttl=args.ttl)
    token = body["access_token"]
    if args.deriva_cred:
        merge_deriva_credential(args.deriva_cred, args.hostname, token, owner=owner, protect_login=protect_login)
        log.info(f"wrote bearer-token for {args.hostname} to {args.deriva_cred}")
    if args.cookiejar:
        merge_cookiejar(args.cookiejar, args.hostname, token, cookie_name=args.cookie_name, owner=owner,
                        expires_in=body.get("expires_in"), secure=token_url.startswith("https:"))
        log.info(f"wrote cookie {args.cookie_name} for {args.hostname} to {args.cookiejar}")
    print(token)
    return 0


# robot: long-running daemons that renew their own tokens (ADR-0010 Section 3.7)

EXPORT_BUNDLE_VERSION = 1
CLIENT_CREDENTIALS_KEY = "client-credentials"
DEFAULT_CHECK_TIMEOUT = 10.0


def resolve_owner(owner_name):
    """--owner: the (uid, gid, home) of the account the robot's files go to. Needs root,
    and a POSIX system."""
    if owner_name is None:
        return None
    if sys.platform == "win32":
        raise ManageError("--owner is not supported on Windows")
    import pwd  # POSIX only
    if os.geteuid() != 0:
        raise ManageError("--owner needs root, to hand the files to another account")
    try:
        account = pwd.getpwnam(owner_name)
    except KeyError:
        raise ManageError(f"no such account: {owner_name}")
    return account.pw_uid, account.pw_gid, account.pw_dir


def default_deriva_credential_file(home=None) -> str:
    """deriva-py's default credential file of tokens (deriva.core.DEFAULT_CREDENTIAL_FILE,
    ~/.deriva/credential.json), in the given home directory or the current user's.
    deriva-py's paths are written out here because credenza-manage does not depend on it."""
    return os.path.join(home or os.path.expanduser("~"), ".deriva", "credential.json")


CLIENT_CREDENTIALS_FILE_VERSION = 1


def default_client_credentials_file(home=None) -> str:
    """deriva-py's default client-credentials file (deriva.core.DEFAULT_CLIENT_CREDENTIALS_FILE,
    ~/.deriva/client-credentials.json), in the given home directory or the current user's."""
    return os.path.join(home or os.path.expanduser("~"), ".deriva", "client-credentials.json")


def read_client_credentials_file(path: str) -> dict:
    """A deriva-py client-credentials file: {"version": 1, "hosts": {hostname: entry}}.

    It holds robots' configuration, apart from the tokens in credential.json, which
    older tools rewrite whole. A file that does not exist reads as empty; another
    version is refused rather than rewritten.
    """
    doc = read_json_file(path, "client-credentials file")
    if not doc:
        return {"version": CLIENT_CREDENTIALS_FILE_VERSION, "hosts": {}}
    if doc.get("version") != CLIENT_CREDENTIALS_FILE_VERSION:
        raise ManageError(f"client-credentials file {path} has version {doc.get('version')!r}; this tool "
                          f"handles version {CLIENT_CREDENTIALS_FILE_VERSION}")
    if not isinstance(doc.get("hosts"), dict):
        raise ManageError(f"client-credentials file {path} has no hosts object")
    return doc


def update_client_credentials_file(path: str, update, *, owner=None) -> None:
    """Read-modify-write a client-credentials file under its sidecar lock, then replace
    it atomically (mode 0600, owner kept). update(hosts) changes the hosts object and
    returns whether anything changed; keys this tool does not know are kept."""
    target = os.path.realpath(path)
    make_dirs_owned(os.path.dirname(target), owner)
    with sidecar_lock(target):
        doc = read_client_credentials_file(target)
        if update(doc["hosts"]):
            write_private_file(target, json.dumps(doc, indent=2, ensure_ascii=False) + "\n", owner=owner)


def client_credentials_entry(client_id: str, resources, *, secret=None, secret_file=None, token_url=None) -> dict:
    """The client-credentials file entry that selects deriva-py's renewing credential
    (ADR-0010 Section 6.3): the secret inline, or the path of a file holding it."""
    entry: dict = {"client_id": client_id, "auth_method": "client_secret_basic"}
    if secret_file is not None:
        entry["client_secret_file"] = os.path.abspath(secret_file)
    else:
        entry["client_secret"] = secret
    entry["resource"] = list(resources)
    if token_url:
        entry["token_url"] = token_url
    return entry


def merge_client_credentials(path: str, hostname: str, entry: dict, *, owner=None) -> None:
    """Put a robot's entry under hostname in a client-credentials file, leaving other
    hosts in place."""
    def update(hosts):
        if hostname in hosts:
            log.info(f"replacing the existing entry for {hostname} in {path}")
        hosts[hostname] = entry
        return True
    update_client_credentials_file(path, update, owner=owner)


def write_export_bundle(path: str, hostname: str, token_url: str, entry: dict) -> None:
    """A setup bundle for deriva-credenza-auth-utils install-robot on the robot's host.
    It carries the secret inline, so it is written with mode 0600."""
    bundle = {"version": EXPORT_BUNDLE_VERSION, "hostname": hostname, "token_url": token_url,
              CLIENT_CREDENTIALS_KEY: entry}
    write_private_file(path, json.dumps(bundle, indent=2, ensure_ascii=False) + "\n")


def session_url_for(token_url: str) -> str:
    """The session endpoint next to a token endpoint (.../authn/token -> .../authn/session)."""
    base = token_url.rstrip("/")
    return (base[: -len("/token")] if base.endswith("/token") else base) + "/session"


def revoke_url_for(token_url: str) -> str:
    base = token_url.rstrip("/")
    return (base[: -len("/token")] if base.endswith("/token") else base) + "/revoke"


def stored_robot_secret(entry: dict) -> str:
    """Read the secret back from what was written, as the robot will."""
    if "client_secret_file" in entry:
        return read_secret_file(entry["client_secret_file"])
    return entry["client_secret"]


def check_timeout_for(args, registry: str) -> float:
    """--check-timeout, else the server's reload interval plus a margin. When the server
    configuration this tool sees does not reload the very registry written, waiting
    cannot help: fail at once."""
    if args.check_timeout is not None:
        return args.check_timeout
    interval = server_reload_interval()
    if same_file(registry, configured_registry_path()) and interval == 0:
        raise ManageError("the robot is set up, but cannot be checked yet: the server does not reload the "
                          "registry (CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL is 0); restart it, then check "
                          "with token mint")
    return (interval + WAIT_MARGIN_SECONDS) if interval else DEFAULT_CHECK_TIMEOUT


def check_robot(client_id: str, token_url: str, entry: dict, timeout: float) -> None:
    """Verify a robot end to end: mint with the stored secret (retrying a 401 until the
    timeout, while the server has not yet reloaded the registry), read the session the
    robot gets, print it, and revoke the token."""
    secret = stored_robot_secret(entry)
    resources = entry.get("resource") or ()
    deadline = time.monotonic() + timeout
    while True:
        try:
            body = request_token(token_url, client_id, secret, resources=resources)
            break
        except TokenRequestError as ex:
            if ex.status != 401 or time.monotonic() >= deadline:
                raise ManageError(f"robot check failed: {ex}; if the server has not reloaded the registry, "
                                  f"restart it (or set CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL)")
            log.debug(f"not accepted yet (HTTP {ex.status}); retrying")
            time.sleep(min(1.0, max(0.1, deadline - time.monotonic())))
    token = body["access_token"]
    session_url = session_url_for(token_url)
    try:
        resp = requests.get(session_url, params=[("resource", r) for r in resources],
                            headers={"Authorization": f"Bearer {token}"}, timeout=TOKEN_REQUEST_TIMEOUT)
        if resp.status_code != 200:
            raise ManageError(f"robot check failed: GET {session_url} answered HTTP {resp.status_code}")
        try:
            session = resp.json()
        except ValueError:
            raise ManageError(f"robot check failed: GET {session_url} did not return JSON")
        print(json.dumps(session, indent=2, ensure_ascii=False))
        log.info(f"robot {client_id} checked: it gets a token and the session above")
    finally:
        revoke_url = revoke_url_for(token_url)
        try:
            requests.post(revoke_url, data={"token": token}, auth=(client_id, secret), timeout=TOKEN_REQUEST_TIMEOUT)
            log.debug(f"revoked the check's token at {revoke_url}")
        except requests.RequestException as ex:
            log.warning(f"could not revoke the check's token at {revoke_url}: {ex}")


def cmd_robot_add(args) -> int:
    """Register a robot client and write what its daemon needs, in one step (ADR-0010
    Section 3.4 add-robot). The secret is generated and never printed."""
    if args.export and (args.client_credentials_file or args.secret_out or args.owner or args.check):
        raise ManageError("--export writes a bundle for another host: --client-credentials-file, --secret-out, "
                          "--owner and --check do not apply")
    owner_info = resolve_owner(args.owner)
    owner = owner_info[:2] if owner_info else None

    path = registry_path(args)
    doc = load_document(path, create=True)
    created_file = not os.path.exists(path)
    if args.client_id in doc["clients"]:
        raise ManageError(f"client already exists: {args.client_id}")

    absolute = args.absolute_lifetime or server_ceiling()
    idle = args.max_session_ttl or absolute
    if idle > absolute:
        raise ManageError(f"idle TTL ({idle} s) is longer than the absolute lifetime ({absolute} s)")
    resources, default_resources = resolve_defaults(args.resources, None, fallback=[server_default_resource()])
    scopes, default_scopes = resolve_defaults(args.scopes, None, fallback=[])
    claims = parse_claims(args.claims) if args.claims is not None else None

    secret = generate_secret()
    now = utc_now()
    entry = {}
    if args.desc is not None:
        entry["desc"] = args.desc
    if args.realm is not None:
        entry["realm"] = args.realm
    entry["adapter"] = {"name": CLIENT_SECRET_ADAPTER, "client_secret_hash": hash_secret(secret)}
    entry["allowed_grant_types"] = ["client_credentials"]
    entry["allowed_resources"] = resources
    entry["default_resources"] = default_resources
    entry["allowed_scopes"] = scopes
    entry["default_scopes"] = default_scopes
    entry["max_session_ttl_seconds"] = idle
    entry["absolute_session_lifetime_seconds"] = absolute
    if claims is not None:
        entry["additional_claims"] = claims
    entry["created_at"] = now
    entry["secret_rotated_at"] = now
    check_grants_for_client(entry, refuse=True)
    check_lifetimes(entry)

    cred_path = None
    if not args.export:
        cred_path = args.client_credentials_file or default_client_credentials_file(
            owner_info[2] if owner_info else None)
        read_client_credentials_file(cred_path)  # refuse one this tool cannot write before registering
    token_url = args.token_url or default_token_url(args.hostname)
    cred_entry = client_credentials_entry(args.client_id, resources,
                                          secret=None if args.secret_out else secret,
                                          secret_file=args.secret_out, token_url=args.token_url)

    doc["clients"][args.client_id] = entry
    save_document(path, doc)
    if created_file:
        log.info(f"created new client registry {path}")
    log.info(f"added robot {args.client_id} to {path}")

    created_secret_file = None
    try:
        if args.export:
            write_export_bundle(args.export, args.hostname, token_url,
                                client_credentials_entry(args.client_id, resources, secret=secret,
                                                         token_url=args.token_url))
            log.info(f"wrote the robot's setup bundle to {args.export}; on the robot's host, run "
                     f"deriva-credenza-auth-utils --host {args.hostname} install-robot "
                     f"{os.path.basename(args.export)}")
        else:
            if args.secret_out:
                existed = os.path.exists(args.secret_out)
                write_private_file(args.secret_out, secret + "\n", owner=owner)
                created_secret_file = None if existed else args.secret_out
                log.info(f"wrote the robot's secret to {args.secret_out}")
            assert cred_path is not None  # set above when not exporting
            merge_client_credentials(cred_path, args.hostname, cred_entry, owner=owner)
            log.info(f"wrote the robot's entry for {args.hostname} to {cred_path}")
    except Exception as ex:
        # leave nothing behind: a registry entry whose secret nobody holds is useless
        del doc["clients"][args.client_id]
        save_document(path, doc)
        if created_secret_file and os.path.exists(created_secret_file):
            os.unlink(created_secret_file)
        log.error(f"removed robot {args.client_id} from {path} again: writing its files failed")
        if isinstance(ex, ManageError):
            raise
        raise ManageError(f"writing the robot's files failed: {ex}")

    if args.check:
        check_robot(args.client_id, token_url, cred_entry, check_timeout_for(args, path))
        # the server has used the new entry, so there is no reload left to report or wait for
        _written.clear()
    return 0


def rotate_secret_targets(args, secret: str, client_id: str, entry: dict) -> None:
    """Write a rotated secret where robots read it (client rotate-secret
    --client-credentials-file, --secret-out, --export). Never prints it."""
    owner_info = resolve_owner(args.owner)
    owner = owner_info[:2] if owner_info else None
    if args.client_credentials_file:
        changed = []

        def update(hosts):
            for cc in hosts.values():
                if not isinstance(cc, dict) or cc.get("client_id") != client_id:
                    continue
                if "client_secret_file" in cc:
                    continue  # its secret file is --secret-out (checked before rotating)
                cc["client_secret"] = secret
                changed.append(cc)
            return bool(changed)
        update_client_credentials_file(args.client_credentials_file, update, owner=owner)
        if changed:
            log.info(f"updated {len(changed)} entr{'y' if len(changed) == 1 else 'ies'} in "
                     f"{args.client_credentials_file}")
    if args.secret_out:
        write_private_file(args.secret_out, secret + "\n", owner=owner)
        log.info(f"wrote the new secret to {args.secret_out}")
    if args.export:
        token_url = args.token_url or default_token_url(args.hostname)
        resources = entry.get("allowed_resources") or [server_default_resource()]
        write_export_bundle(args.export, args.hostname, token_url,
                            client_credentials_entry(client_id, resources, secret=secret, token_url=args.token_url))
        log.info(f"wrote a setup bundle with the new secret to {args.export}")


# session: live sessions in the server's session store (ADR-0010 Section 3.9)

AUDIT_LOGGER_NAME = "credenza.telemetry.audit.logger"
# resource servers cache a session this long (ClientSessionCachedProxy)
SESSION_PROXY_CACHE_SECONDS = 60


def open_session_store():
    """The server's session store, opened from the server's configuration exactly as the
    server opens it (backend, credentials, encryption). Refuses the Memory backend, which
    lives inside the server process, and a SQLite file that does not exist here."""
    config = server_config()
    backend = config.get("STORAGE_BACKEND", "memory")
    if backend == "memory":
        raise ManageError("the server's session store is the Memory backend (CREDENZA_STORAGE_BACKEND), which "
                          "lives inside the server process: no other process can reach its sessions, and only "
                          "a restart ends them (all of them)")
    if backend == "sqlite":
        # the backend's own default when no URL is set
        db_path = str(config.get("STORAGE_BACKEND_URL") or os.path.expanduser("~/credenza-sqlite.db"))
        if not os.path.exists(db_path):
            raise ManageError(f"the server's SQLite session database ({db_path}, CREDENZA_STORAGE_BACKEND_URL) "
                              f"does not exist here: run this on the Credenza host, with the server's "
                              f"configuration and from its working directory")
    try:
        store = create_session_store(config)
    except ValueError as ex:
        raise ManageError(f"cannot open the server's session store: {ex}")
    except Exception as ex:
        raise ManageError(f"cannot open the server's {backend} session store: {type(ex).__name__}: {ex}")
    log.debug(f"session store: {backend}" + (", encrypted" if store.crypto_codec else ""))
    return store, config


@contextlib.contextmanager
def audit_sink(config):
    """Send audit events where the server sends them: syslog (LOCAL1, "credenza-audit")
    with CREDENZA_AUDIT_USE_SYSLOG on a host that has it, else stderr. The handler is
    removed afterwards."""
    audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)
    before = list(audit_logger.handlers)
    init_audit_logger(use_syslog=bool(config.get("AUDIT_USE_SYSLOG", True)))
    try:
        yield
    finally:
        for handler in audit_logger.handlers[:]:
            if handler not in before:
                audit_logger.removeHandler(handler)
                handler.close()


def server_claim_maps(config) -> dict:
    """The realms' claim maps, built from the server's IdP profiles
    (CREDENZA_OIDC_IDP_PROFILES_FILE) as the server builds them, so a session's identity is
    worked out as the server works it out. No profiles file, as for the server, means the
    default claim map."""
    path = config.get("OIDC_IDP_PROFILES_FILE", "config/oidc_idp_profiles.json")
    try:
        with open(path, encoding="utf-8") as fh:
            profiles = json.load(fh)
    except FileNotFoundError:
        log.debug(f"no IdP profiles at {path}; using the default claim map")
        return {}
    except (OSError, json.JSONDecodeError) as ex:
        raise ManageError(f"cannot read the server's IdP profiles {path}: {ex}")
    return build_realm_claim_maps(profiles)


def type_name(session) -> str:
    """The session's type as a plain string ("service", "user", ...): a session read back
    from the store holds it as a string, one built in this process as a SessionType."""
    return SessionType(session.session_type).value


def session_identity(session, realm_maps) -> str:
    """The session's identity, "<iss>/<sub>" (a bare sub for service sessions), as the
    audit log records it and resource servers see it."""
    return audit_identity(session.userinfo, session.realm, realm_maps)["identity"] or "-"


def select_sessions(store, realm_maps, *, client=None, identity=None, session_ids=None) -> list:
    """The live sessions an operator's selector names, as (session_id, SessionData), oldest
    first: those issued to a client (any type: service, device, derived, ...), those of
    one identity (every type, a person's browser, device and derived sessions alike), or
    the sessions named by id. A session past its absolute lifetime is left out (the server
    deletes it when it is next used).

    Records are read without ever being deleted: a record this process cannot decrypt or
    parse is skipped and counted, and when none can be read at all the configuration is
    taken to be wrong (the encryption setting or key is not the server's) and nothing is
    returned."""
    now = int(time.time())
    found, readable, unreadable = [], 0, 0
    candidates = session_ids if session_ids else store.list_session_ids()
    for sid in candidates:
        try:
            session = store.read_session_data(sid)
        except Exception as ex:
            unreadable += 1
            log.debug(f"cannot read session {sid}: {type(ex).__name__}: {ex}")
            continue
        if session is None:
            if session_ids:
                log.warning(f"no live session {sid}")
            continue  # ended between the scan and the read
        readable += 1
        if client is not None and session.issued_to_client() != client:
            continue
        if identity is not None and session_identity(session, realm_maps) != identity:
            continue
        if session.absolute_expires_at is not None and now >= int(session.absolute_expires_at):
            continue
        found.append((sid, session))
    if unreadable and not readable:
        raise ManageError(f"none of the {unreadable} session record(s) read can be read with this configuration: "
                          f"CREDENZA_ENCRYPT_SESSION_DATA or the encryption key is probably not the server's; "
                          f"nothing was changed")
    if unreadable:
        log.warning(f"{unreadable} session record(s) could not be read and were skipped")
    found.sort(key=lambda item: item[1].created_at)
    return found


def selector(args):
    """The selector given (--client, --identity or --session) as (kind, value, kwargs)."""
    if getattr(args, "session", None):
        return "session", " ".join(args.session), {"session_ids": args.session}
    if args.identity:
        return "identity", args.identity, {"identity": args.identity}
    return "client", args.client, {"client": args.client}


def describe(kind: str, value: str, count: int, done: str) -> str:
    """A one-line summary: e.g. "3 live session(s) of client X", "revoked 2 session(s) of
    identity Y", "1 of the sessions named is live"."""
    if kind == "session":
        if done == "live":
            return f"{count} of the sessions named {'is' if count == 1 else 'are'} live"
        return f"{done} {count} of the sessions named" if count else "none of the sessions named is live"
    what = f"{kind} {value}"
    if done == "live":
        return f"{count} live session(s) of {what}"
    return f"{done} {count} session(s) of {what}" if count else f"no live sessions of {what}"


def utc_time(ts) -> str:
    if ts is None:
        return "-"
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def duration(seconds) -> str:
    """A short duration, e.g. 45s, 12m, 3h05m, 2d04h."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"
    return f"{seconds // 86400}d{seconds % 86400 // 3600:02d}h"


def cmd_session_list(args) -> int:
    store, config = open_session_store()
    realm_maps = server_claim_maps(config)
    kind, value, kwargs = selector(args)
    sessions = select_sessions(store, realm_maps, **kwargs)
    now = int(time.time())
    columns = ("session_id", "type", "identity", "client", "created_at", "age", "last_activity",
               "idle_expires_at", "absolute_expires_at")
    rows: list = [columns]
    for sid, s in sessions:
        rows.append((sid, type_name(s), session_identity(s, realm_maps), s.issued_to_client() or "-",
                     utc_time(s.created_at), duration(now - s.created_at), f"{duration(now - s.updated_at)} ago",
                     utc_time(s.expires_at), utc_time(s.absolute_expires_at)))
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(columns))]
    for row in rows:
        print("  ".join(str(v).ljust(widths[i]) for i, v in enumerate(row)).rstrip())
    log.info(describe(kind, value, len(sessions), "live"))
    return 0


def revoke_sessions(kind: str, value: str, **kwargs) -> list:
    """End the live sessions a selector names: delete each as the server would (its record
    and both key mappings), audit each where the server's audit events go, and check that
    none came back (a PUT /session or a refresh already under way can write a
    just-deleted session back). Only the local session is ended: upstream IdP tokens a
    browser or device session held are not revoked at the IdP. Returns the sessions."""
    store, config = open_session_store()
    realm_maps = server_claim_maps(config)
    sessions = select_sessions(store, realm_maps, **kwargs)
    operator = getpass.getuser()
    with audit_sink(config):
        for sid, session in sessions:
            store.delete_session(sid)
            audit_event("session_revoked_by_operator", session_id=sid, session_type=type_name(session),
                        client_id=session.issued_to_client(), realm=session.realm,
                        **audit_identity(session.userinfo, session.realm, realm_maps),
                        selected_by=kind, upstream_tokens_revoked=False, operator=operator,
                        tool="credenza-manage")
    returned = [sid for sid, _ in sessions if store.read_session_data(sid) is not None]
    for sid in returned:
        log.warning(f"session {sid} was written back while being revoked; deleting it again")
        store.delete_session(sid)
    if not sessions:
        log.info(describe(kind, value, 0, "revoked"))
        return sessions
    log.info(f"{describe(kind, value, len(sessions), 'revoked')}; resource servers may honor a cached session "
             f"for up to {SESSION_PROXY_CACHE_SECONDS} s")
    if any(s.is_primary() for _, s in sessions):
        log.info("upstream IdP tokens those login sessions held were not revoked at the IdP; they stay valid "
                 "there until they expire, but nothing in Credenza refers to them any more")
    return sessions


def cmd_session_revoke(args) -> int:
    kind, value, kwargs = selector(args)
    revoke_sessions(kind, value, **kwargs)
    if kind == "client":
        log.info("the client can still get new tokens until it is disabled or its secret rotated "
                 "(client disable --revoke-sessions does both)")
    elif kind == "identity":
        log.info("the person can sign in again: to keep them out, act at the identity provider or on their "
                 "authorization data (their next login gets their roles afresh)")
    return 0


def check_revoke_after_disable(args) -> None:
    """client disable --revoke-sessions: the sessions are revoked only once the server has
    seen the disable, or the client's next token request (a robot's 401 backstop) would
    simply get a new one. Refused, before anything changes, when this tool cannot know
    when that is."""
    path = registry_path(args)
    if not same_file(path, configured_registry_path()):
        raise ManageError(f"--revoke-sessions needs the registry the server configuration names "
                          f"({configured_registry_path()}), to know when the server sees the disable; run "
                          f"client disable, then session revoke once the server has reloaded the registry")
    interval = server_reload_interval()
    if not interval:
        raise ManageError("--revoke-sessions needs the server to reload the registry "
                          "(CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL is unset or 0): run client disable, restart "
                          "the server, then run session revoke")
    open_session_store()  # refuse an unreachable store before disabling


# argument parsing

REGISTRY_HELP = f"client registry file (default: $CREDENZA_CLIENT_REGISTRY_FILE, else {DEFAULT_REGISTRY})"
DEBUG_HELP = ("log each step, with Credenza's and the HTTP library's debug output, to stderr "
              "(secret and token values are never logged)")


def build_parser() -> argparse.ArgumentParser:
    """credenza-manage <group> <action>: commands are grouped by what they act on.

    --debug, and --registry for commands that use the registry, are accepted both
    before the group and after the action. The copies on the actions default to
    SUPPRESS so that, when absent, they do not overwrite a value given up front.
    """
    debug_opt = argparse.ArgumentParser(add_help=False)
    debug_opt.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help=DEBUG_HELP)
    registry_opt = argparse.ArgumentParser(add_help=False)
    registry_opt.add_argument("--registry", metavar="PATH", default=argparse.SUPPRESS, help=REGISTRY_HELP)

    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Administer Credenza: manage the clients in its client registry, get tokens for them, "
                    "list and end their sessions, and make client secrets.",
    )
    parser.add_argument("--registry", metavar="PATH", help=REGISTRY_HELP)
    parser.add_argument("--debug", action="store_true", help=DEBUG_HELP)
    groups = parser.add_subparsers(dest="group", metavar="<group>", required=True)

    def group(name: str, help_text: str):
        g = groups.add_parser(name, help=help_text, description=help_text[0].upper() + help_text[1:] + ".")
        return g.add_subparsers(dest="action", metavar="<action>", required=True)

    def action(actions, name: str, help_text: str, *, func, uses_registry: bool, description=None):
        p = actions.add_parser(name, help=help_text, description=description or (help_text[0].upper()
                                                                                    + help_text[1:] + "."),
                               parents=[debug_opt] + ([registry_opt] if uses_registry else []))
        # commands that change the registry run under its lock, and can wait for the
        # server to reload it
        changes_registry = uses_registry and name not in ("list", "show")
        if changes_registry:
            p.add_argument("--wait", action="store_true",
                           help="after the change, wait until the server's next registry check is due "
                                "(CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL from the server configuration "
                                "this tool sees, plus a margin), so a following request sees it")
        p.set_defaults(func=locked(func) if changes_registry else func)
        return p

    def client_options(p, *, adding: bool):
        """Options client add and client update share; for update every one is optional
        and changes only that field."""
        p.add_argument("client_id")
        p.add_argument("--desc", help="description")
        p.add_argument("--realm", help="realm (default: derived by the server)")
        p.add_argument("--grant-types", metavar="GRANT[,GRANT...]",
                       help=f"allowed grant types: {', '.join(SUPPORTED_GRANT_TYPES)}"
                            + (" (default: client_credentials, or device_code with --public)" if adding else ""))
        p.add_argument("--resources", metavar="URN[,URN...]",
                       help="allowed resources" + (" (default: the server's CREDENZA_LEGACY_DEFAULT_RESOURCE, "
                                                   f"{DEFAULT_RESOURCE} unless configured)" if adding else
                                                   "; default resources follow if they matched before"))
        p.add_argument("--default-resources", metavar="URN[,URN...]",
                       help="resources a token gets when the request names none; a subset of the allowed "
                            "resources" + (" (default: the allowed resources; '' for none)" if adding else ""))
        p.add_argument("--scopes", metavar="SCOPE[,SCOPE...]",
                       help="allowed scopes; an empty list means the server does not restrict scopes"
                            + (" (default: empty)" if adding else
                               "; default scopes follow if they matched before"))
        p.add_argument("--default-scopes", metavar="SCOPE[,SCOPE...]",
                       help="scopes a token gets when the request names none; a subset of the allowed "
                            "scopes" + (" (default: the allowed scopes; '' for none)" if adding else ""))
        p.add_argument("--max-session-ttl", type=positive_int, metavar="SECONDS",
                       help=f"idle TTL (server default {DEFAULT_CLIENT_AUTH_MAX_SESSION_TTL})")
        p.add_argument("--absolute-lifetime", type=positive_int, metavar="SECONDS",
                       help="hard cap on a client_credentials token's life; must be >= the idle TTL "
                            "(default: the server's ceiling, CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS, "
                            f"{DEFAULT_ABSOLUTE_LIFETIME} s unless raised)")
        p.add_argument("--claims", metavar="JSON",
                       help="additional_claims object" + ("" if adding else ", replacing the current one")
                            + ', e.g. \'{"roles":["admin"]}\'')
        flows = p.add_argument_group("grant and consent settings ('' clears a list)")
        flows.add_argument("--redirect-uris", metavar="URI[,URI...]",
                           help="allowed redirect URIs (needed for authorization_code)")
        flows.add_argument("--token-exchange-targets", metavar="URN[,URN...]",
                           help="resources a token exchange may target (needed for token_exchange)")
        flows.add_argument("--auth-methods", metavar="METHOD[,METHOD...]",
                           help="client authentication methods the adapter accepts, e.g. client_secret_basic "
                                "(default: all the adapter implements)")
        flows.add_argument("--require-consent", action=argparse.BooleanOptionalAction, default=None,
                           help="show the consent page for this client's authorization requests")
        flows.add_argument("--consent-display-name", metavar="TEXT", help="name shown on the consent page")
        auth = p.add_argument_group("client authentication")
        auth.add_argument("--public", action="store_true",
                          help="public client: no adapter and no secret (device or authorization code flows)"
                               + ("" if adding else "; removes the adapter"))
        auth.add_argument("--adapter", metavar="NAME",
                          help="authentication adapter, e.g. client_secret, aws_presigned"
                               + (f" (default: {CLIENT_SECRET_ADAPTER})" if adding else
                                  "; replaces the adapter block"))
        auth.add_argument("--adapter-config", metavar="JSON",
                          help="further adapter settings, e.g. '{\"role_arn\":\"arn:aws:iam::...\"}'; "
                               "never secrets" + ("" if adding else
                                                   ". Without --adapter, merged into the current block"))
        secret_src = auth.add_mutually_exclusive_group()
        secret_src.add_argument("--secret",
                                help=f"client secret for the {CLIENT_SECRET_ADAPTER} adapter, visible in shell "
                                     "history and the process list (default: generate one and print it once)")
        secret_src.add_argument("--secret-file", metavar="PATH",
                                help=f"read the {CLIENT_SECRET_ADAPTER} adapter's client secret from this file")

    # client: entries in the client registry
    clients = group("client", "add, change, inspect and remove clients in the client registry")

    p = action(clients, "add", "register a client", func=cmd_add_client, uses_registry=True,
               description="Register a client. By default a confidential client_credentials client using "
                           "the client_secret adapter, with a generated secret printed once.")
    client_options(p, adding=True)
    p.add_argument("--disabled", action="store_true", help="register the client disabled")

    p = action(clients, "update", "change a client's settings", func=cmd_update, uses_registry=True,
               description="Change only the settings given. Use set-field/unset-field for the fields "
                           "without an option, enable/disable for enabled, and rotate-secret for a secret.")
    client_options(p, adding=False)

    p = action(clients, "delete", "remove a client", func=cmd_del_client, uses_registry=True)
    p.add_argument("client_id")

    p = action(clients, "list", "list clients", func=cmd_list, uses_registry=True)
    p.add_argument("-l", "--long", action="store_true",
                   help="also show each client's realm (- when the server derives it) and description")

    p = action(clients, "show", "show a client's entry, secrets redacted", func=cmd_show, uses_registry=True)
    p.add_argument("client_id")

    p = action(clients, "enable", "allow a client to get tokens again", func=cmd_enable, uses_registry=True)
    p.add_argument("client_id")

    p = action(clients, "disable", "stop a client from getting new tokens", func=cmd_disable, uses_registry=True)
    p.add_argument("client_id")
    p.add_argument("--revoke-sessions", action="store_true",
                   help="also end the client's live sessions, once the server has seen the disable (needs "
                        "the server's registry, reload interval and session store; run on the Credenza host)")
    p.set_defaults(func=cmd_disable_and_revoke)

    p = action(clients, "rotate-secret", "rotate a client_secret client's secret", func=cmd_secret,
               uses_registry=True)
    p.add_argument("client_id")
    p.add_argument("new_secret", nargs="?", metavar="<new-secret>|random",
                   help="the new secret, visible in shell history and the process list, or 'random' "
                        "(the default) to generate and print one")
    p.add_argument("--secret-file", metavar="PATH", help="read the new secret from this file")
    targets = p.add_argument_group(
        "where a robot reads the new secret (with any of these, the secret is not printed)")
    targets.add_argument("--client-credentials-file", metavar="PATH",
                         help="replace the inline secret of every entry for this client in this deriva-py "
                              "client-credentials file (e.g. ~/.deriva/client-credentials.json)")
    targets.add_argument("--secret-out", metavar="PATH", help="write the new secret to this file (mode 0600)")
    targets.add_argument("--export", metavar="PATH",
                         help="write a setup bundle with the new secret for deriva-credenza-auth-utils "
                              "install-robot on another host (needs --hostname)")
    targets.add_argument("--hostname", help="for --export: the host the robot works with")
    targets.add_argument("--token-url", metavar="URL",
                         help="for --export: the token endpoint (default: https://<hostname>/authn/token)")
    targets.add_argument("--owner", metavar="USER",
                         help="give files this creates to this account (needs root; not on Windows)")

    p = action(clients, "set-field", "set any client field to a JSON value", func=cmd_set_field,
               uses_registry=True,
               description="Set one client field the server reads to a JSON value. Validated like every "
                           f"write. Fields: {', '.join(SETTABLE_FIELDS)}.")
    p.add_argument("client_id")
    p.add_argument("field")
    p.add_argument("json_value", metavar="JSON_VALUE")

    p = action(clients, "unset-field", "remove a client field, so the server default applies",
               func=cmd_unset_field, uses_registry=True)
    p.add_argument("client_id")
    p.add_argument("field")

    p = action(clients, "set-claim", "set one additional_claims key", func=cmd_set_claim, uses_registry=True)
    p.add_argument("client_id")
    p.add_argument("key")
    p.add_argument("json_value", metavar="JSON_VALUE")

    p = action(clients, "unset-claim", "remove one additional_claims key", func=cmd_unset_claim,
               uses_registry=True)
    p.add_argument("client_id")
    p.add_argument("key")

    # secret: client secrets outside the registry
    secrets_group = group("secret", "make client secrets and their hashes, for registries generated at "
                                    "deploy time")

    p = action(secrets_group, "hash", "print the client_secret_hash for a secret", func=cmd_secret_hash,
               uses_registry=False)
    src = p.add_mutually_exclusive_group()
    src.add_argument("--secret", help="the secret (visible in shell history; default: prompt twice)")
    src.add_argument("--secret-file", metavar="PATH", help="read the secret from this file")

    p = action(secrets_group, "generate", 'generate a secret; print {"client_secret": ..., '
                                          '"client_secret_hash": ...}', func=cmd_secret_generate,
               uses_registry=False)

    # robot: long-running daemons that renew their own tokens
    robots = group("robot", "set up robot daemons, which hold a client secret and renew their own tokens")

    p = action(robots, "add", "register a robot and write what its daemon needs", func=cmd_robot_add,
               uses_registry=True,
               description="Register a robot client (client_credentials, client_secret adapter, an idle TTL "
                           "equal to its absolute lifetime so its session lasts that long whatever its "
                           "activity), generate its secret, and write the entry its daemon's deriva-py reads "
                           "into a client-credentials file, with the secret inline or in a separate file. The "
                           "secret is never printed. With --export, write a setup bundle for another host "
                           "instead.")
    p.add_argument("client_id")
    p.add_argument("hostname", help="the host the robot works with, e.g. www.example.org")
    p.add_argument("--desc", help="description")
    p.add_argument("--realm", help="realm (default: derived by the server)")
    p.add_argument("--resources", metavar="URN[,URN...]",
                   help="allowed (and default) resources (default: the server's CREDENZA_LEGACY_DEFAULT_RESOURCE, "
                        f"{DEFAULT_RESOURCE} unless configured)")
    p.add_argument("--scopes", metavar="SCOPE[,SCOPE...]",
                   help="allowed (and default) scopes; an empty list means the server does not restrict scopes "
                        "(default: empty)")
    p.add_argument("--claims", metavar="JSON", help='additional_claims object, e.g. \'{"roles":["curator"]}\'')
    p.add_argument("--absolute-lifetime", type=positive_int, metavar="SECONDS",
                   help="the life of each of the robot's sessions (default: the server's ceiling, "
                        f"CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS, {DEFAULT_ABSOLUTE_LIFETIME} s unless "
                        "raised); the robot renews at 80%% of it")
    p.add_argument("--max-session-ttl", type=positive_int, metavar="SECONDS",
                   help="idle TTL (default: the absolute lifetime; must not exceed it)")
    files = p.add_argument_group("the robot's files")
    files.add_argument("--client-credentials-file", metavar="PATH",
                       help="the deriva-py client-credentials file to write the entry into (default: "
                            "~/.deriva/client-credentials.json of --owner, or of the current user)")
    files.add_argument("--secret-out", metavar="PATH",
                       help="keep the secret in this file (mode 0600), named by the entry, instead of inline; "
                            "suits secrets mounted from a secret store")
    files.add_argument("--owner", metavar="USER",
                       help="give the files this creates to this account, the daemon's (needs root; not on "
                            "Windows)")
    files.add_argument("--token-url", metavar="URL",
                       help="the token endpoint, written into the entry (default: https://<hostname>/authn/token, "
                            "which deriva-py also assumes)")
    files.add_argument("--export", metavar="PATH",
                       help="instead of writing local files, write a setup bundle (secret inline, mode 0600) "
                            "for deriva-credenza-auth-utils install-robot on the robot's host")
    p.add_argument("--check", action="store_true",
                   help="verify end to end: get a token with the stored secret, show the session it gives, and "
                        "revoke it")
    p.add_argument("--check-timeout", type=float, metavar="SECONDS",
                   help="how long --check retries while the server has not yet reloaded the registry (default: "
                        "the server's reload interval plus a margin; 10 s when that is unknown)")

    # session: live sessions in the server's session store
    sessions_group = group("session", "list or end live sessions -- a client's, a person's, or named ones -- in "
                                      "the server's session store (run on the Credenza host)")

    def session_selector(p, *, by_id_help):
        which = p.add_mutually_exclusive_group(required=True)
        which.add_argument("--client", metavar="CLIENT_ID",
                           help="the sessions issued to this registered client, of any type")
        which.add_argument("--identity", metavar="IDENTITY",
                           help="one person's (or service's) sessions of every type -- browser, device and "
                                "derived: the identity as the audit log records it, <iss>/<sub> (a bare sub for "
                                "a service)")
        which.add_argument("--session", metavar="SESSION_ID", nargs="+", help=by_id_help)

    p = action(sessions_group, "list", "list live sessions", func=cmd_session_list, uses_registry=False,
               description="List live sessions, oldest first, with their type, identity, client, age, last "
                           "activity and expiry. Reads the server's session store with the server's "
                           "configuration; the Memory backend cannot be reached.")
    session_selector(p, by_id_help="these sessions, by session id")
    p = action(sessions_group, "revoke", "end live sessions", func=cmd_session_revoke, uses_registry=False,
               description="End live sessions in the server's session store, each audited where the server's "
                           "audit events go. Only Credenza's session ends: upstream IdP tokens a login session "
                           "held are not revoked at the IdP. Ending a client's sessions does not stop it getting "
                           "new ones (disable it or rotate its secret first, or use client disable "
                           "--revoke-sessions); ending a person's does not stop them signing in again.")
    session_selector(p, by_id_help="these sessions, by session id (e.g. from the audit log)")

    # token: tokens for a client
    tokens = group("token", "get tokens for a client")

    p = action(tokens, "mint", "get a token with the client_credentials grant and print it", func=cmd_mint,
               uses_registry=False,
               description="POST a client_credentials grant to the token endpoint and print the access "
                           "token (only) to stdout. Optionally also write it to a deriva-py credential file "
                           "and/or a Netscape-format cookie file.")
    p.add_argument("client_id")
    p.add_argument("hostname", help="host the token is for, e.g. www.example.org or localhost:8443")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--secret", help="client secret (visible in shell history; default: prompt)")
    src.add_argument("--secret-file", metavar="PATH", help="read the client secret from this file")
    p.add_argument("--token-url", metavar="URL", help="token endpoint (default: https://<hostname>/authn/token)")
    p.add_argument("--resource", action="append", metavar="URN",
                   help="resource to bind the token to; repeatable (default: the client's default_resources)")
    p.add_argument("--scope", action="append", metavar="SCOPE", help="scope to request; repeatable")
    p.add_argument("--ttl", type=positive_int, metavar="SECONDS",
                   help="requested token lifetime; the server clamps it")
    p.add_argument("--deriva-cred", metavar="PATH",
                   help="also write the token into this deriva-py credential file, as a service bearer-token")
    p.add_argument("--replace", action="store_true",
                   help="with --deriva-cred, replace a person's login for the host in deriva-py's default credential "
                        "file (~/.deriva/credential.json), which is otherwise refused; other files only warn")
    p.add_argument("--cookie-name", metavar="NAME",
                   help="cookie name for --cookiejar; must be the server's (default: worked out "
                        "as the server does, from CREDENZA_COOKIE_NAME or CREDENZA_ENABLE_LEGACY_API in this "
                        f"environment, else {DEFAULT_COOKIE_NAME}). Bearer tokens need no cookie name")
    p.add_argument("--cookiejar", metavar="PATH", help="also write the token into this Netscape-format cookie file")
    p.add_argument("--owner", metavar="USER",
                   help="give the --deriva-cred and --cookiejar files this creates (and directories created for "
                        "them) to this account; existing files keep their owner (needs root; not on Windows)")

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    restore_logging = configure_logging(args.debug)
    try:
        log.debug(f"command: {args.group} {args.action}")
        return args.func(args)
    except ManageError as ex:
        log.error(str(ex))
        return 1
    except KeyboardInterrupt:
        log.error("interrupted")
        return 130
    except Exception as ex:
        # with --debug, the traceback; without, one line and a pointer to --debug
        log.error(f"unexpected error: {type(ex).__name__}: {ex}"
                  + ("" if args.debug else " (rerun with --debug for details)"),
                  exc_info=args.debug)
        return 1
    finally:
        restore_logging()


if __name__ == "__main__":
    sys.exit(main())
