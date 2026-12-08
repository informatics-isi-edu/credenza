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
"""credenza-manage (credenza.manage): registry commands and mint (ADR-0010 Sections 3.2-3.4)."""
import base64
import http.cookiejar
import json
import os
import stat
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import pytest
import requests

import credenza.env_config as env_config
import credenza.manage as manage_module
import credenza.rest.token as token_mod
from credenza.api.auth.client.client_registry import load_client_registry
from credenza.api.common.crypto import register_default_hashers, verify_secret_candidate
from credenza.api.session.storage.factory import create_session_store
from credenza.api.session.storage.session_store import ISSUED_TO_CLIENT, SessionStore, SessionType
RESOURCE = "urn:deriva:rest:service:all"


@pytest.fixture
def manage():
    """The credenza.manage module; tests patch its attributes through monkeypatch."""
    return manage_module


@pytest.fixture
def registry(tmp_path, monkeypatch):
    # The server settings the CLI reads, as the server does, from the environment and
    # credenza.env; tests set them explicitly. No credenza.env is read: the repository's
    # own config/credenza.env (relative to the test run's directory) would leak in.
    for name in ("CREDENZA_CLIENT_REGISTRY_FILE", "CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS",
                 "CREDENZA_COOKIE_NAME", "CREDENZA_ENABLE_LEGACY_API", "CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL",
                 "CREDENZA_LEGACY_DEFAULT_RESOURCE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(env_config, "dotenv_locations", lambda: [])
    return tmp_path / "client_registry.json"


@pytest.fixture
def run(manage, registry, capsys, monkeypatch):
    """Run a command against the test registry; return (exit code, stdout, stderr).

    bcrypt's cost is lowered to its minimum: hashes stay real bcrypt and verify the
    same way, without the default cost's quarter second per hash.
    """
    gensalt = manage.bcrypt.gensalt
    monkeypatch.setattr(manage.bcrypt, "gensalt", lambda: gensalt(rounds=4))

    def _run(*argv):
        code = manage.main(["--registry", str(registry), *argv])
        out, err = capsys.readouterr()
        return code, out, err
    return _run


def read(registry):
    return json.loads(registry.read_text(encoding="utf-8"))


def verifies(secret, entry):
    register_default_hashers()
    return verify_secret_candidate(secret, stored_hash=entry["adapter"]["client_secret_hash"])


# add-client

def test_add_client_creates_registry_and_prints_secret_once(run, registry):
    code, out, err = run("client", "add", "test-admin", "--claims", '{"roles":["admin"]}')
    assert code == 0
    secret = out.strip()
    assert secret and "\n" not in secret
    assert "created new client registry" in err and "added client test-admin" in err

    doc = read(registry)
    entry = doc["clients"]["test-admin"]
    assert entry["adapter"]["name"] == "client_secret"
    assert entry["adapter"]["client_secret_hash"].startswith("bcrypt:")
    assert secret not in registry.read_text(encoding="utf-8")
    assert verifies(secret, entry)
    assert entry["allowed_grant_types"] == ["client_credentials"]
    assert entry["allowed_resources"] == [RESOURCE] and entry["default_resources"] == [RESOURCE]
    assert entry["allowed_scopes"] == [] and entry["default_scopes"] == []
    assert entry["additional_claims"] == {"roles": ["admin"]}
    assert entry["created_at"] == entry["secret_rotated_at"]
    assert entry["created_at"].endswith("Z")
    assert "max_session_ttl_seconds" not in entry and "absolute_session_lifetime_seconds" not in entry

    record = load_client_registry(str(registry)).clients["test-admin"]
    assert record.additional_claims == {"roles": ["admin"]}


def test_add_client_with_supplied_secret_prints_nothing(run, registry):
    code, out, _ = run("client", "add", "svc", "--secret", "given-secret")
    assert code == 0 and out == ""
    assert verifies("given-secret", read(registry)["clients"]["svc"])


def test_add_client_options(run, registry):
    code, _, _ = run("client", "add", "svc", "--desc", "a service", "--resources", "urn:a, urn:b",
                     "--scopes", "s1,s2", "--max-session-ttl", "600", "--absolute-lifetime", "3600")
    assert code == 0
    entry = read(registry)["clients"]["svc"]
    assert entry["desc"] == "a service"
    assert entry["allowed_resources"] == ["urn:a", "urn:b"] == entry["default_resources"]
    assert entry["allowed_scopes"] == ["s1", "s2"] == entry["default_scopes"]
    assert entry["max_session_ttl_seconds"] == 600
    assert entry["absolute_session_lifetime_seconds"] == 3600


@pytest.mark.parametrize("argv", [
    ["--absolute-lifetime", "600"],                              # below the 1800 s default idle TTL
    ["--max-session-ttl", "7200", "--absolute-lifetime", "3600"],
])
def test_add_client_refuses_lifetime_below_idle_ttl(run, registry, argv):
    code, _, err = run("client", "add", "svc", *argv)
    assert code == 1 and "shorter than the idle TTL" in err
    assert not registry.exists()


def test_add_client_refuses_existing(run, registry):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    code, out, err = run("client", "add", "svc")
    assert code == 1 and "already exists" in err and out == ""
    assert registry.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("claims", ["not json", '["a list"]'])
def test_add_client_rejects_bad_claims(run, registry, claims):
    code, _, err = run("client", "add", "svc", "--claims", claims)
    assert code == 1 and "--claims" in err
    assert not registry.exists()


# validation, atomic write, backup

def test_invalid_result_is_refused_and_file_untouched(run, registry):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    # "not a urn" is not a valid resource identifier (ClientRecord validation)
    code, _, err = run("client", "add", "bad", "--resources", "not a urn")
    assert code == 1 and "fails registry validation" in err
    assert registry.read_text(encoding="utf-8") == before
    assert [p.name for p in registry.parent.iterdir() if p.name.endswith(".tmp")] == []


def test_backup_holds_previous_content(run, registry):
    run("client", "add", "one")
    first = registry.read_text(encoding="utf-8")
    run("client", "add", "two")
    assert Path(str(registry) + ".bak").read_text(encoding="utf-8") == first


def test_hand_edited_entries_and_unknown_keys_survive(run, registry):
    hand = {
        "version": "0.1",
        "custom_top_level": {"keep": True},
        "clients": {
            "hand-made": {
                "desc": "edited by hand",
                "public": True,
                "allowed_grant_types": ["device_code"],
                "allowed_resources": ["urn:x"],
                "operator_note": "not a field the server knows",
            }
        },
    }
    registry.write_text(json.dumps(hand), encoding="utf-8")
    assert run("client", "add", "svc")[0] == 0
    doc = read(registry)
    assert doc["version"] == "0.1"
    assert doc["custom_top_level"] == {"keep": True}
    assert doc["clients"]["hand-made"] == hand["clients"]["hand-made"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_mode_preserved(run, registry):
    run("client", "add", "one")
    os.chmod(registry, 0o640)
    run("client", "add", "two")
    assert stat.S_IMODE(os.stat(registry).st_mode) == 0o640


def test_missing_registry_is_an_error_except_for_add(run, registry):
    for argv in (["client", "list"], ["client", "show", "x"], ["client", "delete", "x"],
                 ["client", "disable", "x"], ["client", "rotate-secret", "x"]):
        code, _, err = run(*argv)
        assert code == 1 and "not found" in err
    assert not registry.exists()


def test_registry_from_environment(manage, registry, monkeypatch, capsys):
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_FILE", str(registry))
    assert manage.main(["client", "add", "svc"]) == 0
    capsys.readouterr()
    assert "svc" in read(registry)["clients"]


def test_options_after_the_action(manage, registry, capsys):
    """--registry and --debug work after the action as well as before the group."""
    assert manage.main(["client", "add", "svc", "--registry", str(registry), "--debug"]) == 0
    err = capsys.readouterr().err
    assert " DEBUG credenza.manage: " in err and "(from --registry)" in err
    assert "svc" in read(registry)["clients"]
    # given up front, an action that does not repeat them keeps them
    assert manage.main(["--registry", str(registry), "--debug", "client", "list"]) == 0
    captured = capsys.readouterr()
    assert "svc" in captured.out and " DEBUG credenza.manage: " in captured.err


def test_group_without_action_is_a_usage_error(manage, capsys):
    for argv in (["client"], ["token"], ["secret"], []):
        with pytest.raises(SystemExit) as exc:
            manage.main(argv)
        assert exc.value.code == 2
    capsys.readouterr()


def test_token_and_secret_groups_take_no_registry(manage, capsys):
    with pytest.raises(SystemExit):
        manage.main(["secret", "generate", "--registry", "x.json"])
    assert "unrecognized arguments: --registry" in capsys.readouterr().err


# client delete, enable, disable

def test_del_client(run, registry):
    run("client", "add", "one")
    run("client", "add", "two")
    assert run("client", "delete", "one")[0] == 0
    assert list(read(registry)["clients"]) == ["two"]


def test_unknown_client_is_an_error(run, registry):
    run("client", "add", "one")
    for argv in (["client", "delete", "x"], ["client", "enable", "x"], ["client", "disable", "x"], ["client", "show", "x"],
                 ["client", "rotate-secret", "x"], ["client", "set-claim", "x", "k", "1"], ["client", "unset-claim", "x", "k"]):
        code, _, err = run(*argv)
        assert code == 1 and "no such client: x" in err


def test_disable_and_enable(run, registry):
    run("client", "add", "svc")
    assert run("client", "disable", "svc")[0] == 0
    assert read(registry)["clients"]["svc"]["enabled"] is False
    assert load_client_registry(str(registry)).clients["svc"].enabled is False

    code, _, err = run("client", "disable", "svc")
    assert code == 0 and "already disabled" in err

    assert run("client", "enable", "svc")[0] == 0
    assert "enabled" not in read(registry)["clients"]["svc"]
    assert load_client_registry(str(registry)).clients["svc"].enabled is True


# claims

def test_set_and_unset_claim(run, registry):
    run("client", "add", "svc")
    assert run("client", "set-claim", "svc", "roles", '["admin","curator"]')[0] == 0
    assert run("client", "set-claim", "svc", "groups", '["g1"]')[0] == 0
    assert read(registry)["clients"]["svc"]["additional_claims"] == {
        "roles": ["admin", "curator"], "groups": ["g1"]}

    assert run("client", "unset-claim", "svc", "roles")[0] == 0
    assert read(registry)["clients"]["svc"]["additional_claims"] == {"groups": ["g1"]}
    assert run("client", "unset-claim", "svc", "groups")[0] == 0
    assert "additional_claims" not in read(registry)["clients"]["svc"]

    code, _, err = run("client", "unset-claim", "svc", "groups")
    assert code == 0 and "not set" in err


def test_set_claim_rejects_bad_json(run, registry):
    run("client", "add", "svc")
    code, _, err = run("client", "set-claim", "svc", "roles", "[admin]")
    assert code == 1 and "not valid JSON" in err


# secret

def test_secret_rotation_generated(run, registry):
    _, old, _ = run("client", "add", "svc")
    before = read(registry)["clients"]["svc"]
    code, out, _ = run("client", "rotate-secret", "svc")
    assert code == 0
    new = out.strip()
    after = read(registry)["clients"]["svc"]
    assert new and new != old.strip()
    assert verifies(new, after) and not verifies(old.strip(), after)
    assert after["secret_rotated_at"] >= before["secret_rotated_at"]
    assert after["created_at"] == before["created_at"]

    code, out, _ = run("client", "rotate-secret", "svc", "random")
    assert code == 0 and out.strip() and out.strip() != new


def test_secret_rotation_given_value_prints_nothing(run, registry):
    run("client", "add", "svc")
    code, out, _ = run("client", "rotate-secret", "svc", "chosen")
    assert code == 0 and out == ""
    assert verifies("chosen", read(registry)["clients"]["svc"])


def test_secret_rotation_replaces_plaintext_secret(run, registry):
    registry.write_text(json.dumps({"version": "1", "clients": {"legacy": {
        "adapter": {"name": "client_secret", "client_secret": "plain-text", "client_secret_hash_scheme": "plain"},
        "allowed_grant_types": ["client_credentials"],
    }}}), encoding="utf-8")
    code, out, _ = run("client", "rotate-secret", "legacy")
    assert code == 0
    adapter = read(registry)["clients"]["legacy"]["adapter"]
    assert "client_secret" not in adapter and "client_secret_hash_scheme" not in adapter
    assert verifies(out.strip(), read(registry)["clients"]["legacy"])


def test_secret_refuses_non_secret_client(run, registry):
    registry.write_text(json.dumps({"version": "1", "clients": {"pub": {
        "public": True, "allowed_grant_types": ["device_code"]}}}), encoding="utf-8")
    code, _, err = run("client", "rotate-secret", "pub")
    assert code == 1 and "does not use the client_secret adapter" in err


# list, show

def test_list(run, registry):
    run("client", "add", "alpha", "--claims", '{"roles":["admin"],"groups":[]}', "--max-session-ttl", "600")
    run("client", "add", "beta")
    run("client", "disable", "beta")
    run("client", "add", "gamma", "--public")
    code, out, _ = run("client", "list")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split() == ["client_id", "auth", "grants", "enabled", "created_at",
                                "secret_rotated_at", "idle_ttl", "absolute_lifetime", "claims"]
    alpha = lines[1].split()
    assert alpha[:4] == ["alpha", "client_secret", "client_credentials", "yes"]
    assert alpha[6:] == ["600", "-", "groups,roles"]
    beta = lines[2].split()
    assert beta[0] == "beta" and beta[3] == "no" and beta[8] == "-"
    gamma = lines[3].split()
    assert gamma[1:3] == ["public", "device_code"] and gamma[5] == "-"  # no secret, so no secret_rotated_at


def test_list_long(run, registry):
    """--long adds realm and description, the description last and on one line."""
    run("client", "add", "alpha", "--realm", "shared", "--desc", "Nightly\n  ingest  job")
    run("client", "add", "beta")
    code, out, _ = run("client", "list", "--long")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split()[-3:] == ["claims", "realm", "desc"]
    assert lines[1].split()[-4:] == ["shared", "Nightly", "ingest", "job"]
    assert lines[1].endswith("Nightly ingest job")
    assert lines[2].split()[-2:] == ["-", "-"]


def test_list_grants(run, registry):
    """Grants show by short name whatever form the registry holds."""
    registry.write_text(json.dumps({"version": "1", "clients": {
        "app": {"public": True, "allowed_grant_types": ["authorization_code",
                                                        "urn:ietf:params:oauth:grant-type:token-exchange"]},
        "bot": {"adapter": {"name": "client_secret", "client_secret_hash": "x"},
                "allowed_grant_types": ["client_credentials"]},
        "bare": {"public": True},
        "odd": {"public": True, "allowed_grant_types": ["password"]},
    }}), encoding="utf-8")
    code, out, _ = run("client", "list")
    assert code == 0
    grants = {line.split()[0]: line.split()[2] for line in out.splitlines()[1:]}
    assert grants == {"app": "authorization_code,token_exchange", "bot": "client_credentials",
                      "bare": "-", "odd": "password"}


def test_show_redacts_secrets(run, registry):
    _, secret, _ = run("client", "add", "svc", "--claims", '{"roles":["admin"]}')
    code, out, _ = run("client", "show", "svc")
    assert code == 0
    shown = json.loads(out)["svc"]
    assert shown["adapter"]["client_secret_hash"] == "<hash present>"
    assert shown["additional_claims"] == {"roles": ["admin"]}
    assert "bcrypt" not in out and secret.strip() not in out


def test_show_flags_plaintext_secret(run, registry):
    registry.write_text(json.dumps({"version": "1", "clients": {"legacy": {
        "adapter": {"name": "client_secret", "client_secret": "plain-text"}}}}), encoding="utf-8")
    code, out, _ = run("client", "show", "legacy")
    assert code == 0 and "plain-text" not in out
    assert json.loads(out)["legacy"]["adapter"]["client_secret"] == "<plaintext secret present>"


# the server loads what the CLI writes

def test_server_loads_every_file_written(run, registry):
    run("client", "add", "a", "--claims", '{"roles":["admin"]}')
    run("client", "add", "b", "--resources", "urn:x,urn:y", "--scopes", "s")
    run("client", "set-claim", "b", "groups", '["g"]')
    run("client", "disable", "a")
    run("client", "rotate-secret", "b")
    loaded = load_client_registry(str(registry), missing_ok=False)
    assert set(loaded.clients) == {"a", "b"}
    assert loaded.clients["b"].additional_claims == {"groups": ["g"]}


# client types, grants, adapters

def test_add_public_device_client(run, registry):
    code, out, _ = run("client", "add", "cli-app", "--public", "--desc", "a CLI", "--default-resources", "",
                       "--max-session-ttl", "7200")
    assert code == 0 and out == ""  # no secret
    entry = read(registry)["clients"]["cli-app"]
    assert entry["public"] is True and "adapter" not in entry
    assert entry["allowed_grant_types"] == ["device_code"]
    assert entry["allowed_resources"] == [RESOURCE] and entry["default_resources"] == []
    assert "secret_rotated_at" not in entry
    record = load_client_registry(str(registry)).clients["cli-app"]
    assert record.public and record.adapter_instance is None


@pytest.mark.parametrize("argv", [
    ["--public", "--adapter", "client_secret"],
    ["--public", "--secret", "s"],
    ["--public", "--adapter-config", "{}"],
    ["--public", "--secret-file", "s.txt"],
    ["--public", "--grant-types", "client_credentials"],
])
def test_add_public_client_refusals(run, registry, argv):
    code, _, err = run("client", "add", "cli-app", *argv)
    assert code == 1 and "public" in err
    assert not registry.exists()


def test_public_token_exchange_allowed_with_warning(run, registry):
    """The server lets a public client exchange tokens without authenticating it; the CLI
    allows that but says what it means."""
    code, _, err = run("client", "add", "cli-app", "--public", "--grant-types", "device_code,token_exchange",
                       "--token-exchange-targets", RESOURCE)
    assert code == 0
    assert "warning: a public client's token exchanges are not authenticated" in err


def test_grant_types_aliases_and_urns(run, registry):
    run("client", "add", "svc", "--grant-types",
        "client_credentials, urn:ietf:params:oauth:grant-type:token-exchange,device_code,device_code")
    assert read(registry)["clients"]["svc"]["allowed_grant_types"] == [
        "client_credentials", "token_exchange", "device_code"]


@pytest.mark.parametrize("value", ["password", "refresh_token", "bogus", ""])
def test_grant_types_refused(run, registry, value):
    code, _, err = run("client", "add", "svc", "--grant-types", value)
    assert code == 1 and ("unsupported grant type" in err or "at least one grant type" in err)


def test_add_aws_presigned_client(run, registry):
    code, out, _ = run("client", "add", "etl", "--adapter", "aws_presigned",
                       "--adapter-config", '{"role_arn": "arn:aws:iam::123456789012:role/etl"}',
                       "--max-session-ttl", "7200", "--absolute-lifetime", "86400")
    assert code == 0 and out == ""
    entry = read(registry)["clients"]["etl"]
    assert entry["adapter"] == {"name": "aws_presigned", "role_arn": "arn:aws:iam::123456789012:role/etl"}
    assert "secret_rotated_at" not in entry
    assert load_client_registry(str(registry)).clients["etl"].adapter_config is not None


@pytest.mark.parametrize("argv, message", [
    (["--adapter", "nope"], "unknown adapter"),
    (["--adapter", "aws_presigned", "--adapter-config", '{"role_arn": "r"}', "--secret", "s"], "--secret applies"),
    (["--adapter-config", '{"client_secret": "plain"}'], "must not carry secrets"),
    (["--adapter-config", '{"name": "x"}'], "use --adapter"),
    (["--adapter-config", "[1]"], "JSON object"),
    (["--adapter", "aws_presigned"], "fails registry validation"),  # role_arn required
])
def test_adapter_refusals(run, registry, argv, message):
    code, _, err = run("client", "add", "svc", *argv)
    assert code == 1 and message in err


def test_secret_refuses_aws_client(run, registry):
    run("client", "add", "etl", "--adapter", "aws_presigned", "--adapter-config", '{"role_arn": "r"}')
    code, _, err = run("client", "rotate-secret", "etl")
    assert code == 1 and "does not use the client_secret adapter" in err


def test_defaults_set_apart(run, registry):
    run("client", "add", "svc", "--resources", "urn:a,urn:b", "--default-resources", "urn:a",
        "--scopes", "s1,s2", "--default-scopes", "")
    entry = read(registry)["clients"]["svc"]
    assert entry["allowed_resources"] == ["urn:a", "urn:b"] and entry["default_resources"] == ["urn:a"]
    assert entry["allowed_scopes"] == ["s1", "s2"] and entry["default_scopes"] == []

    code, _, err = run("client", "add", "bad", "--resources", "urn:a", "--default-resources", "urn:z")
    assert code == 1 and "fails registry validation" in err


def test_add_disabled(run, registry):
    run("client", "add", "svc", "--disabled")
    assert read(registry)["clients"]["svc"]["enabled"] is False


def test_lifetimes_against_server_ceiling(run, registry, monkeypatch):
    monkeypatch.delenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", raising=False)

    # absolute lifetime above the ceiling: a warning; the idle TTL the server will cut: a note
    code, _, err = run("client", "add", "svc", "--max-session-ttl", "88200", "--absolute-lifetime", "88200")
    assert code == 0
    assert "credenza-manage: warning: absolute lifetime 88200 s is above the server's ceiling (86400 s" in err
    assert "note: idle TTL 88200 s is longer than the absolute lifetime the server will apply (86400 s" in err

    # idle TTL above the ceiling with no absolute lifetime set: accepted, with the note only
    code, _, err = run("client", "add", "svc2", "--max-session-ttl", "90000")
    assert code == 0 and ": warning:" not in err and "note: idle TTL 90000 s" in err

    code, _, err = run("client", "add", "svc3", "--max-session-ttl", "3600", "--absolute-lifetime", "86400")
    assert code == 0 and ": warning:" not in err and "note:" not in err

    # a ceiling raised on the server, and set in this environment, silences both
    monkeypatch.setenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", "100000")
    code, _, err = run("client", "add", "svc4", "--max-session-ttl", "88200", "--absolute-lifetime", "88200")
    assert code == 0 and ": warning:" not in err and "note:" not in err
    code, _, err = run("client", "add", "svc5", "--absolute-lifetime", "200000")
    assert code == 0 and "ceiling (100000 s, CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS)" in err

    monkeypatch.setenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", "lots")
    code, _, err = run("client", "add", "svc6")
    assert code == 0 and "ignoring CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS='lots'" in err


# update

def test_update_changes_only_given_fields(run, registry):
    _, secret, _ = run("client", "add", "svc", "--desc", "old", "--claims", '{"roles":["a"]}')
    before = read(registry)["clients"]["svc"]
    code, out, _ = run("client", "update", "svc", "--desc", "new", "--max-session-ttl", "600", "--grant-types",
                       "client_credentials,token_exchange")
    assert code == 0 and out == ""
    after = read(registry)["clients"]["svc"]
    assert after["desc"] == "new" and after["max_session_ttl_seconds"] == 600
    assert after["allowed_grant_types"] == ["client_credentials", "token_exchange"]
    for key in ("adapter", "allowed_resources", "default_resources", "additional_claims",
                "created_at", "secret_rotated_at"):
        assert after[key] == before[key]
    assert verifies(secret.strip(), after)


def test_update_defaults_follow_only_when_they_matched(run, registry):
    run("client", "add", "same", "--resources", "urn:a", "--scopes", "s1")
    run("client", "update", "same", "--resources", "urn:a,urn:b", "--scopes", "s1,s2")
    entry = read(registry)["clients"]["same"]
    assert entry["default_resources"] == ["urn:a", "urn:b"] and entry["default_scopes"] == ["s1", "s2"]

    run("client", "add", "apart", "--resources", "urn:a,urn:b", "--default-resources", "urn:a")
    run("client", "update", "apart", "--resources", "urn:a,urn:b,urn:c")
    assert read(registry)["clients"]["apart"]["default_resources"] == ["urn:a"]
    code, _, err = run("client", "update", "apart", "--resources", "urn:b")  # urn:a no longer allowed
    assert code == 1 and "fails registry validation" in err
    assert run("client", "update", "apart", "--resources", "urn:b", "--default-resources", "urn:b")[0] == 0


def test_update_claims_replace(run, registry):
    run("client", "add", "svc", "--claims", '{"roles":["a"],"groups":["g"]}')
    run("client", "update", "svc", "--claims", '{"roles":["b"]}')
    assert read(registry)["clients"]["svc"]["additional_claims"] == {"roles": ["b"]}


def test_update_refusals(run, registry):
    run("client", "add", "svc")
    for argv, message in (
        ([], "nothing to update"),
        (["--secret", "s"], "use client rotate-secret"),
        (["--public", "--adapter", "client_secret"], "public"),
        (["--absolute-lifetime", "600"], "shorter than the idle TTL"),
        (["--grant-types", "bogus"], "unsupported grant type"),
    ):
        code, _, err = run("client", "update", "svc", *argv)
        assert code == 1 and message in err, (argv, err)
    code, _, err = run("client", "update", "nope", "--desc", "x")
    assert code == 1 and "no such client" in err


def test_update_switch_to_public_and_back(run, registry):
    run("client", "add", "svc", "--grant-types", "client_credentials,device_code")
    code, _, err = run("client", "update", "svc", "--public")
    assert code == 1 and "cannot use client_credentials" in err
    assert run("client", "update", "svc", "--public", "--grant-types", "device_code")[0] == 0
    entry = read(registry)["clients"]["svc"]
    assert entry["public"] is True and "adapter" not in entry and "secret_rotated_at" not in entry

    code, out, _ = run("client", "update", "svc", "--adapter", "client_secret", "--grant-types", "client_credentials")
    assert code == 0
    entry = read(registry)["clients"]["svc"]
    assert "public" not in entry and verifies(out.strip(), entry) and "secret_rotated_at" in entry


def test_update_adapter_config_merges(run, registry):
    run("client", "add", "etl", "--adapter", "aws_presigned", "--adapter-config", '{"role_arn": "r1"}')
    run("client", "update", "etl", "--adapter-config", '{"role_arn": "r2", "request_attempts": 5}')
    assert read(registry)["clients"]["etl"]["adapter"] == {
        "name": "aws_presigned", "role_arn": "r2", "request_attempts": 5}
    code, _, err = run("client", "update", "etl", "--adapter-config", '{"client_secret_hash": "x"}')
    assert code == 1 and "must not carry secrets" in err

    run("client", "add", "pub", "--public")
    code, _, err = run("client", "update", "pub", "--adapter-config", '{"role_arn": "r"}')
    assert code == 1 and "no adapter to configure" in err


# set-field, unset-field

def test_set_and_unset_field(run, registry):
    run("client", "add", "svc")
    assert run("client", "set-field", "svc", "require_consent", "true")[0] == 0
    assert run("client", "set-field", "svc", "allowed_auth_methods", '["client_secret_basic"]')[0] == 0
    entry = read(registry)["clients"]["svc"]
    assert entry["require_consent"] is True and entry["allowed_auth_methods"] == ["client_secret_basic"]
    assert run("client", "unset-field", "svc", "require_consent")[0] == 0
    assert "require_consent" not in read(registry)["clients"]["svc"]
    code, _, err = run("client", "unset-field", "svc", "require_consent")
    assert code == 0 and "not set" in err


def test_set_required_claims_and_denied_message(run, registry):
    run("client", "add", "svc")
    requirement = {"groups": ["https://auth.example.org/group-a"], "roles": "curator"}
    assert run("client", "set-field", "svc", "required_claims", json.dumps(requirement))[0] == 0
    assert run("client", "set-field", "svc", "denied_message", '"Ask the administrators."')[0] == 0
    entry = read(registry)["clients"]["svc"]
    assert entry["required_claims"] == requirement
    assert entry["denied_message"] == "Ask the administrators."


@pytest.mark.parametrize("field, value, message", [
    ("required_claims", '["groups"]', "must be a JSON object"),
    ("required_claims", '{"groups": []}', "fails registry validation"),
    ("required_claims", '{"groups": [{"id": "x"}]}', "fails registry validation"),
    ("denied_message", '["x"]', "must be a JSON string"),
    ("adapter", '{"name": "client_secret", "client_secret": "x"}', "update --adapter"),
    ("created_at", '"2020-01-01T00:00:00Z"', "maintained by credenza-manage"),
    ("max_session_tll_seconds", "60", "unknown client field"),
    ("allowed_grant_types", '["password"]', "unsupported grant type"),
    ("allowed_grant_types", '"client_credentials"', "must be a JSON list"),
    ("absolute_session_lifetime_seconds", "60", "shorter than the idle TTL"),
    ("max_session_ttl_seconds", '"600"', "positive integer"),
    ("public", "true", "client update --public"),
    ("enabled", '"false"', "must be a JSON boolean"),
    ("require_consent", "1", "must be a JSON boolean"),
    ("allowed_scopes", '"read"', "must be a JSON list of strings"),
    ("allowed_claims", '["roles", 1]', "must be a JSON list of strings"),
    ("allowed_redirect_uris", '"https://a/cb"', "must be a JSON list of strings"),
    ("additional_claims", "[1, 2]", "must be a JSON object"),
    ("consent_labels", '["x"]', "must be a JSON object of strings"),
    ("consent_labels", '{"urn:x": 1}', "must be a JSON object of strings"),
    ("desc", "42", "must be a JSON string"),
    ("max_session_ttl_seconds", "true", "must be a JSON positive integer"),
    ("allowed_resources", "[]", "needs at least one allowed resource"),
    ("allowed_resources", '["urn:x"]', "fails registry validation"),  # defaults no longer a subset
])
def test_set_field_refusals(run, registry, field, value, message):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    code, _, err = run("client", "set-field", "svc", field, value)
    assert code == 1 and message in err, err
    assert registry.read_text(encoding="utf-8") == before


def test_unset_field_checks(run, registry, monkeypatch):
    monkeypatch.delenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", raising=False)
    run("client", "add", "svc", "--max-session-ttl", "90000", "--absolute-lifetime", "90000")
    # without an absolute lifetime the server applies its ceiling and shortens the idle TTL
    code, _, err = run("client", "unset-field", "svc", "absolute_session_lifetime_seconds")
    assert code == 0 and "note: idle TTL 90000 s" in err
    code, _, err = run("client", "set-field", "svc", "absolute_session_lifetime_seconds", "3600")
    assert code == 1 and "shorter than the idle TTL" in err
    code, _, err = run("client", "unset-field", "svc", "adapter")
    assert code == 1 and "update --adapter" in err


# secret hash, secret generate

def test_secret_hash_and_generate(run, manage, monkeypatch, tmp_path):
    code, out, _ = run("secret", "hash", "--secret", "given")
    assert code == 0 and out.startswith("bcrypt:")
    assert verifies("given", {"adapter": {"client_secret_hash": out.strip()}})

    secret_file = tmp_path / "s"
    secret_file.write_text("from-file\n")
    _, out, _ = run("secret", "hash", "--secret-file", str(secret_file))
    assert verifies("from-file", {"adapter": {"client_secret_hash": out.strip()}})

    _, out, _ = run("secret", "generate")
    pair = json.loads(out)
    assert verifies(pair["client_secret"], {"adapter": {"client_secret_hash": pair["client_secret_hash"]}})

    answers = iter(["typed", "typed"])
    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: next(answers))
    _, out, _ = run("secret", "hash")
    assert verifies("typed", {"adapter": {"client_secret_hash": out.strip()}})

    answers = iter(["one", "two"])
    code, out, err = run("secret", "hash")
    assert code == 1 and out == "" and "differ" in err


# parity with a registry written by hand

def test_cli_reproduces_hand_written_registry(run, registry, tmp_path):
    """The CLI can build each kind of client found in a deployed, hand-written registry."""
    hand = {"version": "0.1", "clients": {
        "cli-app": {
            "desc": "Python CLI/API", "enabled": True, "public": True,
            "allowed_grant_types": ["device_code"],
            "allowed_resources": [RESOURCE],
            "max_session_ttl_seconds": 7200,
        },
        "svc-prod": {
            "desc": "Production service", "enabled": False,
            "adapter": {"name": "client_secret", "client_secret": "prod-secret"},
            "allowed_grant_types": ["client_credentials"],
            "allowed_resources": [RESOURCE],
            "allowed_scopes": ["svc-read"], "default_scopes": ["svc-read"],
            "max_session_ttl_seconds": 88200, "absolute_session_lifetime_seconds": 88200,
            "additional_claims": {"name": "Production Service Account",
                                  "claims": [{"id": "svc-role", "display_name": "Service role"}]},
        },
        "etl-ingest": {
            "desc": "Containerized ETL (role-based)", "enabled": True,
            "adapter": {"name": "aws_presigned", "role_arn": "arn:aws:iam::123456789012:role/etl"},
            "allowed_grant_types": ["client_credentials"],
            "allowed_resources": [RESOURCE],
            "allowed_scopes": ["etl-ingest"], "default_scopes": ["etl-ingest"],
            "max_session_ttl_seconds": 7200, "absolute_session_lifetime_seconds": 86400,
            "additional_claims": {"name": "Ingest Service Account",
                                  "claims": [{"id": "ingest", "display_name": "Ingest role"},
                                             {"id": "admins", "display_name": "Admin role"}]},
        },
    }}
    hand_path = tmp_path / "hand.json"
    hand_path.write_text(json.dumps(hand))

    c = hand["clients"]
    assert run("client", "add", "cli-app", "--public", "--desc", c["cli-app"]["desc"],
               "--default-resources", "", "--max-session-ttl", "7200")[0] == 0
    # The hand-written entries set no default_resources (a token request must then name
    # its resource, or get 403); add-client defaults them to the allowed resources
    # unless told otherwise.
    assert run("client", "add", "svc-prod", "--desc", c["svc-prod"]["desc"], "--disabled",
               "--secret", "prod-secret", "--scopes", "svc-read", "--default-resources", "",
               "--max-session-ttl", "88200", "--absolute-lifetime", "88200",
               "--claims", json.dumps(c["svc-prod"]["additional_claims"]))[0] == 0
    assert run("client", "add", "etl-ingest", "--desc", c["etl-ingest"]["desc"],
               "--adapter", "aws_presigned",
               "--adapter-config", json.dumps({"role_arn": c["etl-ingest"]["adapter"]["role_arn"]}),
               "--scopes", "etl-ingest", "--default-resources", "",
               "--max-session-ttl", "7200", "--absolute-lifetime", "86400",
               "--claims", json.dumps(c["etl-ingest"]["additional_claims"]))[0] == 0

    register_default_hashers()
    expected = load_client_registry(str(hand_path)).clients
    actual = load_client_registry(str(registry)).clients
    assert set(actual) == set(expected)
    compared = ("desc", "enabled", "public", "allowed_grant_types", "allowed_resources", "default_resources",
                "allowed_scopes", "default_scopes", "max_session_ttl_seconds",
                "absolute_session_lifetime_seconds", "additional_claims", "adapter_class")
    for client_id in expected:
        for field in compared:
            assert getattr(actual[client_id], field) == getattr(expected[client_id], field), (client_id, field)
    # the secret client authenticates with the same secret, stored hashed instead of in plaintext
    stored = read(registry)["clients"]["svc-prod"]["adapter"]
    assert "client_secret" not in stored and verifies("prod-secret", {"adapter": stored})
    etl_adapter = actual["etl-ingest"].adapter_config
    assert etl_adapter is not None
    assert etl_adapter.config_dict["role_arn"] == "arn:aws:iam::123456789012:role/etl"


COMPARED_FIELDS = (
    "desc", "enabled", "public", "allowed_grant_types", "allowed_auth_methods",
    "allowed_resources", "default_resources", "allowed_scopes", "default_scopes",
    "allowed_redirect_uris", "allowed_token_exchange_targets",
    "max_session_ttl_seconds", "absolute_session_lifetime_seconds", "additional_claims",
    "require_consent", "consent_display_name", "consent_labels", "adapter_class",
)


def test_cli_reproduces_shipped_sample_registry(run, registry):
    """Every client in config/client_registry_sample.json can be built with the CLI."""
    sample_path = Path(__file__).resolve().parent.parent / "config" / "client_registry_sample.json"
    sample = json.loads(sample_path.read_text(encoding="utf-8"))["clients"]

    mcp = sample["deriva-mcp"]
    chatbot = sample["deriva-chatbot"]
    etl = sample["aws-deriva-etl-test-ec2"]
    steps = [
        ["client", "add", "deriva-py", "--public", "--desc", sample["deriva-py"]["desc"], "--default-resources", ""],
        ["client", "add", "deriva-mcp", "--desc", mcp["desc"], "--secret", "mcp-secret",
         "--grant-types", "authorization_code,client_credentials,token_exchange",
         "--auth-methods", "client_secret_basic,client_secret_post",
         "--redirect-uris", ",".join(mcp["allowed_redirect_uris"]),
         "--scopes", ",".join(mcp["allowed_scopes"]), "--default-scopes", "",
         "--token-exchange-targets", ",".join(mcp["allowed_token_exchange_targets"]),
         "--resources", ",".join(mcp["allowed_resources"]), "--default-resources", "",
         "--max-session-ttl", "28800", "--claims", json.dumps(mcp["additional_claims"]),
         "--require-consent", "--consent-display-name", mcp["consent_display_name"]],
        ["client", "set-field", "deriva-mcp", "consent_labels", json.dumps(mcp["consent_labels"])],
        ["client", "add", "deriva-chatbot", "--public", "--desc", chatbot["desc"],
         "--grant-types", "authorization_code",
         "--redirect-uris", ",".join(chatbot["allowed_redirect_uris"]),
         "--resources", ",".join(chatbot["allowed_resources"]), "--default-resources", "",
         "--scopes", ",".join(chatbot["allowed_scopes"]), "--default-scopes", "",
         "--require-consent", "--consent-display-name", chatbot["consent_display_name"],
         "--max-session-ttl", "28800"],
        ["client", "set-field", "deriva-chatbot", "consent_labels", json.dumps(chatbot["consent_labels"])],
        ["client", "add", "aws-deriva-etl-test-ec2", "--desc", etl["desc"], "--adapter", "aws_presigned",
         "--adapter-config", json.dumps({"role_arn": etl["adapter"]["role_arn"]}),
         "--scopes", "aws-deriva-etl-ingest", "--default-resources", "",
         "--max-session-ttl", "7200", "--absolute-lifetime", "86400",
         "--claims", json.dumps(etl["additional_claims"])],
    ]
    for argv in steps:
        code, _, err = run(*argv)
        assert code == 0, (argv[:2], err)
        assert ": warning:" not in err, (argv[:2], err)

    register_default_hashers()
    expected = load_client_registry(str(sample_path)).clients
    actual = load_client_registry(str(registry)).clients
    assert set(actual) == set(expected)
    for client_id in expected:
        for field in COMPARED_FIELDS:
            assert getattr(actual[client_id], field) == getattr(expected[client_id], field), (client_id, field)


def test_flow_options(run, registry):
    run("client", "add", "web", "--grant-types", "authorization_code,token_exchange",
        "--redirect-uris", "https://app/cb", "--token-exchange-targets", "urn:x",
        "--auth-methods", "client_secret_post", "--require-consent", "--consent-display-name", "Web App")
    entry = read(registry)["clients"]["web"]
    assert entry["allowed_redirect_uris"] == ["https://app/cb"]
    assert entry["allowed_token_exchange_targets"] == ["urn:x"]
    assert entry["allowed_auth_methods"] == ["client_secret_post"]
    assert entry["require_consent"] is True and entry["consent_display_name"] == "Web App"

    run("client", "update", "web", "--auth-methods", "", "--no-require-consent", "--consent-display-name", "")
    entry = read(registry)["clients"]["web"]
    for key in ("allowed_auth_methods", "require_consent", "consent_display_name"):
        assert key not in entry


def test_grant_companion_warnings(run, registry):
    code, _, err = run("client", "add", "web", "--grant-types", "authorization_code")
    assert code == 0 and "authorization_code needs allowed_redirect_uris" in err
    code, _, err = run("client", "add", "ex", "--grant-types", "token_exchange")
    assert code == 0 and "token_exchange needs allowed_token_exchange_targets" in err
    code, _, err = run("client", "update", "web", "--redirect-uris", "https://app/cb")
    assert code == 0 and ": warning:" not in err


@pytest.mark.parametrize("argv, message", [
    (["--auth-methods", "client_secret_jwt"], "does not implement client_secret_jwt"),
    (["--adapter", "aws_presigned", "--adapter-config", '{"role_arn": "r"}', "--auth-methods",
      "client_secret_basic"], "does not implement client_secret_basic"),
    (["--public", "--auth-methods", "client_secret_basic"], "only to a client with an adapter"),
])
def test_auth_method_refusals(run, registry, argv, message):
    code, _, err = run("client", "add", "svc", *argv)
    assert code == 1 and message in err


def test_aws_auth_method_accepted(run, registry):
    assert run("client", "add", "etl", "--adapter", "aws_presigned", "--adapter-config", '{"role_arn": "r"}',
               "--auth-methods", "aws_presigned_getcalleridentity")[0] == 0


def test_existing_public_client_with_dead_grant_stays_editable(run, registry):
    """A public client listing client_credentials (as some deployed registries do) can
    still be edited; the CLI warns, and refuses only when told to set such grants."""
    registry.write_text(json.dumps({"version": "0.1", "clients": {"cli-app": {
        "desc": "CLI", "public": True, "allowed_grant_types": ["device_code", "client_credentials"],
        "allowed_resources": [RESOURCE], "max_session_ttl_seconds": 7200}}}), encoding="utf-8")

    code, _, err = run("client", "update", "cli-app", "--desc", "Python CLI")
    assert code == 0
    assert "warning: a public client cannot use client_credentials" in err and "left as it is" in err
    assert read(registry)["clients"]["cli-app"]["desc"] == "Python CLI"

    code, _, err = run("client", "set-field", "cli-app", "max_session_ttl_seconds", "3600")
    assert code == 0 and "left as it is" in err

    code, _, err = run("client", "update", "cli-app", "--grant-types", "device_code,client_credentials")
    assert code == 1 and "cannot use client_credentials" in err
    assert run("client", "update", "cli-app", "--grant-types", "device_code")[0] == 0


def test_update_nothing_given_but_no_require_consent_is_a_change(run, registry):
    run("client", "add", "web", "--require-consent")
    assert run("client", "update", "web", "--no-require-consent")[0] == 0
    assert "require_consent" not in read(registry)["clients"]["web"]


# mint

HOST = "deriva.example.org"
TOKEN_URL = f"https://{HOST}/authn/token"


@pytest.fixture
def token_endpoint(requests_mock):
    return requests_mock.post(TOKEN_URL, json={"access_token": "tok-123", "token_type": "bearer",
                                               "expires_in": 1800})


def sent_form(mock):
    return parse_qs(mock.last_request.text)


def test_mint_prints_token_only(run, token_endpoint):
    code, out, err = run("token", "mint", "svc", HOST, "--secret", "s3cret")
    assert code == 0
    assert out == "tok-123\n"
    assert err == ""
    form = sent_form(token_endpoint)
    assert form == {"grant_type": ["client_credentials"]}  # no resource: the client's default_resources apply
    auth = token_endpoint.last_request.headers["Authorization"]
    assert auth == "Basic " + base64.b64encode(b"svc:s3cret").decode()


def test_mint_request_options(run, requests_mock):
    mock = requests_mock.post("http://localhost:8080/authn/token", json={"access_token": "t"})
    code, _, _ = run("token", "mint", "svc", "localhost:8080", "--secret", "s", "--token-url",
                     "http://localhost:8080/authn/token", "--resource", "urn:a", "--resource", "urn:b",
                     "--scope", "s1", "--scope", "s2", "--ttl", "600")
    assert code == 0
    assert sent_form(mock) == {"grant_type": ["client_credentials"], "resource": ["urn:a", "urn:b"],
                               "scope": ["s1 s2"], "requested_ttl_seconds": ["600"]}


def test_mint_secret_from_file_and_prompt(run, manage, token_endpoint, tmp_path, monkeypatch):
    secret_file = tmp_path / "secret"
    secret_file.write_text("from-file\n")
    assert run("token", "mint", "svc", HOST, "--secret-file", str(secret_file))[0] == 0
    assert token_endpoint.last_request.headers["Authorization"].endswith(
        base64.b64encode(b"svc:from-file").decode())

    monkeypatch.setattr(manage.getpass, "getpass", lambda prompt: "typed")
    assert run("token", "mint", "svc", HOST)[0] == 0
    assert token_endpoint.last_request.headers["Authorization"].endswith(
        base64.b64encode(b"svc:typed").decode())


def test_mint_secret_file_errors(run, tmp_path):
    code, _, err = run("token", "mint", "svc", HOST, "--secret-file", str(tmp_path / "absent"))
    assert code == 1 and "cannot read secret file" in err
    empty = tmp_path / "empty"
    empty.write_text("\n")
    code, _, err = run("token", "mint", "svc", HOST, "--secret-file", str(empty))
    assert code == 1 and "is empty" in err


def test_mint_http_error(run, requests_mock):
    requests_mock.post(TOKEN_URL, status_code=401,
                       json={"error": "unauthorized", "code": 401, "message": "unauthorized_client"})
    code, out, err = run("token", "mint", "svc", HOST, "--secret", "wrong")
    assert code == 1 and out == ""
    assert "HTTP 401" in err and "unauthorized_client" in err


def test_mint_connection_error(run, requests_mock):
    requests_mock.post(TOKEN_URL, exc=requests.ConnectionError("refused"))
    code, out, err = run("token", "mint", "svc", HOST, "--secret", "s")
    assert code == 1 and out == "" and "failed" in err


def test_mint_response_without_token(run, requests_mock):
    requests_mock.post(TOKEN_URL, json={"token_type": "bearer"})
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s")
    assert code == 1 and "no access_token" in err


def test_mint_deriva_cred_bearer_merges(run, token_endpoint, tmp_path):
    cred = tmp_path / "deriva" / "credential.json"
    cred.parent.mkdir()
    cred.write_text(json.dumps({
        "other.example.org": {"cookie": "webauthn=abc"},
        HOST: {"bearer-token": "old", "auth_type": "service", "other-key": 1},
    }))
    inode = os.stat(cred).st_ino
    code, out, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 0 and out == "tok-123\n" and "warning" not in err
    data = json.loads(cred.read_text())
    assert data["other.example.org"] == {"cookie": "webauthn=abc"}
    assert data[HOST] == {"other-key": 1, "bearer-token": "tok-123", "auth_type": "service"}
    if sys.platform != "win32":
        # rewritten in place, as every deriva-py does, not replaced
        assert os.stat(cred).st_ino == inode
        assert stat.S_IMODE(os.stat(cred).st_mode) == 0o600


LOGINS = [{"cookie": "webauthn=person"}, {"bearer-token": "person", "auth_type": "user"},
          {"bearer-token": "person"}]


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


@pytest.mark.parametrize("login", LOGINS)
def test_mint_refuses_to_replace_a_login_in_the_default_file(run, token_endpoint, home, login):
    cred = home / ".deriva" / "credential.json"
    cred.parent.mkdir(parents=True)
    cred.write_text(json.dumps({HOST: login}))
    code, out, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 1 and out == "" and "holds a login" in err and "--replace" in err
    assert not token_endpoint.called  # refused before getting a token
    assert json.loads(cred.read_text()) == {HOST: login}

    code, out, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred), "--replace")
    assert code == 0 and out == "tok-123\n" and "replacing the login" in err
    assert json.loads(cred.read_text()) == {HOST: {"bearer-token": "tok-123", "auth_type": "service"}}


@pytest.mark.parametrize("login", LOGINS)
def test_mint_warns_when_replacing_a_login_in_another_file(run, token_endpoint, tmp_path, home, login):
    cred = tmp_path / "cred.json"
    cred.write_text(json.dumps({HOST: login, "other.example.org": {"cookie": "webauthn=x"}}))
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 0 and "warning: replacing the login" in err
    assert json.loads(cred.read_text())[HOST] == {"bearer-token": "tok-123", "auth_type": "service"}


def test_mint_replaces_a_service_token_in_the_default_file(run, token_endpoint, home):
    cred = home / ".deriva" / "credential.json"
    cred.parent.mkdir(parents=True)
    cred.write_text(json.dumps({HOST: {"bearer-token": "old", "auth_type": "service"}}))
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 0 and "warning" not in err
    assert json.loads(cred.read_text())[HOST]["bearer-token"] == "tok-123"


def test_mint_login_check_repeated_under_the_lock(run, manage, token_endpoint, home, monkeypatch):
    """A login written between the early check and the write is still not replaced."""
    cred = home / ".deriva" / "credential.json"
    cred.parent.mkdir(parents=True)
    cred.write_text(json.dumps({HOST: {"cookie": "webauthn=person"}}))
    monkeypatch.setattr(manage, "read_json_file", lambda path, what: {})  # the early check sees nothing
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 1 and "holds a login" in err
    assert json.loads(cred.read_text()) == {HOST: {"cookie": "webauthn=person"}}


def test_mint_replace_needs_deriva_cred(run, token_endpoint):
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--replace")
    assert code == 1 and "--replace applies to --deriva-cred" in err
    assert not token_endpoint.called


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl locking is POSIX only")
def test_credential_file_locked_in_place_while_written(manage, tmp_path):
    """The lock is on the credential file itself, the one every deriva-py takes."""
    import fcntl
    cred = tmp_path / "credential.json"
    cred.write_text("{}")
    blocked = []

    def update(data):
        fd = os.open(str(cred), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            blocked.append(True)
        finally:
            os.close(fd)
        data["h"] = {"bearer-token": "t", "auth_type": "service"}
    manage.update_in_place(str(cred), update, what="credential file")
    assert blocked == [True]
    assert not (tmp_path / "credential.json.lock").exists()
    assert json.loads(cred.read_text()) == {"h": {"bearer-token": "t", "auth_type": "service"}}


def test_credential_file_created_then_refused_is_removed(manage, tmp_path):
    cred = tmp_path / "new" / "credential.json"

    def refuse(data):
        raise manage.ManageError("no")
    with pytest.raises(manage.ManageError):
        manage.update_in_place(str(cred), refuse, what="credential file")
    assert not cred.exists()


def test_mint_deriva_cred_created(run, token_endpoint, tmp_path):
    cred = tmp_path / "new" / "credential.json"
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))[0] == 0
    assert json.loads(cred.read_text()) == {HOST: {"bearer-token": "tok-123", "auth_type": "service"}}
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(cred).st_mode) == 0o600


def test_mint_deriva_cred_not_json(run, token_endpoint, tmp_path):
    cred = tmp_path / "credential.json"
    cred.write_text("not json")
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--deriva-cred", str(cred))
    assert code == 1 and "cannot read credential file" in err
    assert cred.read_text() == "not json"


def test_mint_cookiejar(run, token_endpoint, tmp_path):
    jar_path = tmp_path / "alice.jar"
    before = int(time.time())
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--cookiejar", str(jar_path))[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    [cookie] = list(jar)
    assert (cookie.domain, cookie.name, cookie.value, cookie.path) == (HOST, "credenza", "tok-123", "/")
    assert cookie.secure
    assert cookie.expires is not None
    assert before + 1800 <= cookie.expires <= int(time.time()) + 1800
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(jar_path).st_mode) == 0o600

    # a second host merges (its port is not part of the cookie domain); the same host
    # and name is replaced
    assert run("token", "mint", "svc", "other.example.org:8443", "--secret", "s", "--token-url", TOKEN_URL,
               "--cookiejar", str(jar_path), "--cookie-name", "webauthn")[0] == 0
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--cookiejar", str(jar_path))[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    assert sorted((c.domain, c.name) for c in jar) == [(HOST, "credenza"), ("other.example.org", "webauthn")]


@pytest.mark.parametrize("env, expected", [
    ({}, "credenza"),
    ({"CREDENZA_ENABLE_LEGACY_API": "true"}, "webauthn"),
    ({"CREDENZA_ENABLE_LEGACY_API": "false"}, "credenza"),
    ({"CREDENZA_COOKIE_NAME": "site_session"}, "site_session"),
    ({"CREDENZA_COOKIE_NAME": "site_session", "CREDENZA_ENABLE_LEGACY_API": "true"}, "site_session"),
])
def test_mint_cookie_name_follows_server_configuration(run, token_endpoint, tmp_path, monkeypatch, env, expected):
    """Without --cookie-name, the cookie name is worked out as the server does."""
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    jar_path = tmp_path / "jar"
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--cookiejar", str(jar_path))[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    assert [c.name for c in jar] == [expected]


def test_mint_cookie_name_option_wins(run, token_endpoint, tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENZA_ENABLE_LEGACY_API", "true")
    jar_path = tmp_path / "jar"
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--cookiejar", str(jar_path), "--cookie-name", "other")[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    assert [c.name for c in jar] == ["other"]


def test_mint_cookiejar_http_token_url_not_secure(run, requests_mock, tmp_path):
    requests_mock.post("http://localhost:8080/authn/token", json={"access_token": "t", "expires_in": 60})
    jar_path = tmp_path / "jar"
    assert run("token", "mint", "svc", "localhost:8080", "--secret", "s", "--token-url",
               "http://localhost:8080/authn/token", "--cookiejar", str(jar_path))[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    [cookie] = list(jar)
    assert cookie.domain == "localhost" and not cookie.secure


def test_mint_against_real_token_endpoint(run, registry, app, requests_mock, tmp_path):
    """add-client then mint, with mint's HTTP request served by Credenza's own /token handler."""
    register_default_hashers()
    _, secret, _ = run("client", "add", "test-admin", "--claims", '{"roles":["admin"]}')
    secret = secret.strip()

    app.config["CLIENT_REGISTRY"] = load_client_registry(str(registry))
    app.config.setdefault("IDP_CLAIM_MAPS", {})
    if "token" not in app.blueprints:
        app.register_blueprint(token_mod.token_blueprint)
    flask_client = app.test_client()

    def forward(request, context):
        resp = flask_client.post("/token", data=request.body, headers={
            "Authorization": request.headers["Authorization"],
            "Content-Type": request.headers["Content-Type"],
        })
        context.status_code = resp.status_code
        return resp.get_data(as_text=True)

    requests_mock.post(TOKEN_URL, text=forward)

    code, out, err = run("token", "mint", "test-admin", HOST, "--secret", secret, "--deriva-cred",
                         str(tmp_path / "cred.json"))
    assert code == 0, err
    token = out.strip()
    _, session = app.config["SESSION_STORE"].get_active_session_by_session_key(token)
    assert session is not None and session.is_service
    assert session.userinfo["sub"] == "urn:credenza:client:auth:client_secret:test-admin"
    assert session.userinfo.get("roles") == ["admin"]
    assert session.allowed_resources == [RESOURCE]

    code, out, err = run("token", "mint", "test-admin", HOST, "--secret", "wrong")
    assert code == 1 and out == "" and "HTTP 401" in err

    run("client", "disable", "test-admin")
    app.config["CLIENT_REGISTRY"] = load_client_registry(str(registry))
    code, _, err = run("token", "mint", "test-admin", HOST, "--secret", secret)
    assert code == 1 and "HTTP 401" in err


# logging

def test_status_and_errors_without_debug(run):
    code, out, err = run("client", "add", "svc", "--secret", "s")
    assert code == 0 and out == ""
    assert err.startswith("created new client registry")  # plain message, no timestamp
    code, _, err = run("client", "delete", "nope")
    assert code == 1 and err == "credenza-manage: error: no such client: nope\n"


def test_debug_logs_steps(run):
    code, _, err = run("--debug", "client", "add", "svc", "--secret", "s")
    assert code == 0
    assert " DEBUG credenza.manage: client registry: " in err
    assert "validation passed: 1 clients" in err
    assert " INFO credenza.manage: added client svc" in err


def test_debug_never_logs_secrets_or_tokens(run, tmp_path, requests_mock):
    requests_mock.post(TOKEN_URL, json={"access_token": "TOKEN-VALUE-xyz", "expires_in": 60})
    _, secret, _ = run("--debug", "client", "add", "svc")
    code, _, err = run("--debug", "client", "add", "svc2", "--secret", "SUPPLIED-SECRET-abc")
    assert code == 0
    code, out, err2 = run("--debug", "token", "mint", "svc", HOST, "--secret", "MINT-SECRET-def",
                          "--deriva-cred", str(tmp_path / "c.json"), "--cookiejar", str(tmp_path / "jar"))
    assert code == 0 and out == "TOKEN-VALUE-xyz\n"
    assert "POST " + TOKEN_URL in err2 and "HTTP 200" in err2
    for leaked in (secret.strip(), "SUPPLIED-SECRET-abc", "MINT-SECRET-def", "TOKEN-VALUE-xyz"):
        assert leaked not in err and leaked not in err2


def test_unexpected_error(run, manage, monkeypatch):
    def boom(_args):
        raise RuntimeError("kaboom")
    # build_parser() looks cmd_list up at each call, so main() picks up the patch
    monkeypatch.setattr(manage, "cmd_list", boom)
    code, _, err = run("client", "list")
    assert code == 1
    assert "unexpected error: RuntimeError: kaboom (rerun with --debug for details)" in err
    assert "Traceback" not in err
    code, _, err = run("--debug", "client", "list")
    assert code == 1 and "Traceback" in err


def test_logging_state_restored(run):
    import logging
    credenza_logger = logging.getLogger("credenza")
    before = (credenza_logger.level, credenza_logger.propagate, list(credenza_logger.handlers))
    run("--debug", "client", "add", "svc", "--secret", "s")
    assert (credenza_logger.level, credenza_logger.propagate, list(credenza_logger.handlers)) == before
    assert logging.getLogger("credenza.manage").handlers == []


def test_debug_never_logs_secrets_or_tokens_over_real_http(run, tmp_path):
    """With --debug, urllib3's connection logging is on too; it runs only for a real HTTP
    request (requests-mock bypasses it), so this test serves the token endpoint locally."""
    import http.server
    import threading

    class TokenHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps({"access_token": "TOKEN-VALUE-real", "expires_in": 60}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A002 - the base class's parameter name
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), TokenHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/authn/token"
        code, out, err = run("--debug", "token", "mint", "svc", "127.0.0.1", "--secret", "REAL-SECRET-xyz",
                             "--token-url", url, "--cookiejar", str(tmp_path / "jar"))
    finally:
        server.shutdown()
        server.server_close()
    assert code == 0 and out == "TOKEN-VALUE-real\n"
    assert " DEBUG urllib3." in err  # urllib3's own logging ran
    assert "REAL-SECRET-xyz" not in err and "TOKEN-VALUE-real" not in err


# secrets

@pytest.mark.parametrize("argv", [
    ["client", "add", "svc", "--secret", ""],
    ["client", "add", "svc", "--secret", "x" * 73],
])
def test_bad_secrets_refused_on_add(run, registry, argv):
    code, out, err = run(*argv)
    assert code == 1 and out == ""
    assert "is empty" in err or "longer than 72 bytes" in err
    assert not registry.exists()


def test_bad_secrets_refused_on_rotate_and_update(run, registry):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    for argv in (["client", "rotate-secret", "svc", ""],
                 ["client", "rotate-secret", "svc", "y" * 100],
                 ["client", "update", "svc", "--adapter", "client_secret", "--secret", ""]):
        code, _, err = run(*argv)
        assert code == 1 and ("is empty" in err or "longer than 72 bytes" in err), (argv, err)
    assert registry.read_text(encoding="utf-8") == before


def test_generated_secret_never_starts_with_dash(manage, monkeypatch):
    draws = iter(["-starts-with-dash", "--also", "fine-secret"])
    monkeypatch.setattr(manage.secrets, "token_urlsafe", lambda n: next(draws))
    assert manage.generate_secret() == "fine-secret"


def test_secret_files(run, registry, tmp_path):
    first = tmp_path / "first.secret"
    first.write_text("from-file-1\n")
    code, out, _ = run("client", "add", "svc", "--secret-file", str(first))
    assert code == 0 and out == ""
    assert verifies("from-file-1", read(registry)["clients"]["svc"])

    second = tmp_path / "second.secret"
    second.write_text("from-file-2")
    code, out, _ = run("client", "rotate-secret", "svc", "--secret-file", str(second))
    assert code == 0 and out == ""
    assert verifies("from-file-2", read(registry)["clients"]["svc"])

    code, _, err = run("client", "rotate-secret", "svc", "inline", "--secret-file", str(second))
    assert code == 1 and "not both" in err

    run("client", "add", "pub", "--public")
    code, out, _ = run("client", "update", "pub", "--adapter", "client_secret", "--grant-types",
                       "client_credentials", "--secret-file", str(first))
    assert code == 0 and out == ""
    assert verifies("from-file-1", read(registry)["clients"]["pub"])

    code, _, err = run("client", "update", "svc", "--secret-file", str(first))
    assert code == 1 and "rotate-secret" in err


# registry writes

def test_failed_replace_leaves_registry_and_no_temp_file(run, registry, manage, monkeypatch):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")

    def refuse(src, dst):
        raise OSError("device busy")
    monkeypatch.setattr(manage.os, "replace", refuse)
    code, _, err = run("client", "disable", "svc")
    assert code == 1 and "device busy" in err
    monkeypatch.undo()
    assert registry.read_text(encoding="utf-8") == before
    assert [p.name for p in registry.parent.iterdir() if p.name.endswith(".tmp")] == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_new_registry_mode_follows_umask_and_temp_is_private(run, registry, manage, monkeypatch):
    seen = {}
    real_load = manage.load_client_registry

    def spy(path, **kwargs):
        seen["mode"] = stat.S_IMODE(os.stat(path).st_mode)
        return real_load(path, **kwargs)
    monkeypatch.setattr(manage, "load_client_registry", spy)
    old = os.umask(0o022)
    try:
        assert run("client", "add", "svc")[0] == 0
    finally:
        os.umask(old)
    assert seen["mode"] == 0o600                       # while it held the content
    assert stat.S_IMODE(os.stat(registry).st_mode) == 0o644


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_symlinked_registry_written_through(run, tmp_path, monkeypatch, manage):
    monkeypatch.setattr(env_config, "dotenv_locations", lambda: [])
    real = tmp_path / "real.json"
    link = tmp_path / "link.json"
    real.write_text(json.dumps({"version": "1", "clients": {}}))
    link.symlink_to(real)
    assert manage.main(["--registry", str(link), "client", "add", "svc"]) == 0
    assert link.is_symlink()
    assert "svc" in json.loads(real.read_text())["clients"]


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl locking is POSIX only")
def test_registry_lock_is_exclusive(manage, registry):
    import fcntl
    registry.write_text(json.dumps({"version": "1", "clients": {}}))
    with manage.sidecar_lock(str(registry)):
        fd = os.open(str(registry) + ".lock", os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl locking is POSIX only")
def test_client_credentials_file_written_under_its_sidecar_lock(manage, tmp_path):
    import fcntl
    cc = tmp_path / "client-credentials.json"
    blocked = []

    def update(hosts):
        fd = os.open(str(cc) + ".lock", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            blocked.append(True)
        finally:
            os.close(fd)
        hosts["h"] = {"client_id": "r"}
        return True
    manage.update_client_credentials_file(str(cc), update)
    assert blocked == [True]
    assert json.loads(cc.read_text()) == {"version": 1, "hosts": {"h": {"client_id": "r"}}}
    assert stat.S_IMODE(os.stat(cc).st_mode) == 0o600


# the server's configuration (credenza.env)

def test_registry_path_from_credenza_env(manage, tmp_path, monkeypatch, capsys):
    for name in ("CREDENZA_CLIENT_REGISTRY_FILE", "CREDENZA_COOKIE_NAME", "CREDENZA_ENABLE_LEGACY_API"):
        monkeypatch.delenv(name, raising=False)
    registry = tmp_path / "from_env_file.json"
    dotenv = tmp_path / "credenza.env"
    dotenv.write_text(f"CREDENZA_CLIENT_REGISTRY_FILE={registry}\n")
    monkeypatch.setattr(env_config, "dotenv_locations", lambda: [dotenv])
    assert manage.main(["client", "add", "svc"]) == 0
    capsys.readouterr()
    assert "svc" in json.loads(registry.read_text())["clients"]


def test_cookie_name_and_ceiling_from_credenza_env(run, token_endpoint, tmp_path, monkeypatch):
    dotenv = tmp_path / "credenza.env"
    dotenv.write_text("CREDENZA_ENABLE_LEGACY_API=true\nCREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS=172800\n")
    monkeypatch.setattr(env_config, "dotenv_locations", lambda: [dotenv])
    jar_path = tmp_path / "jar"
    assert run("token", "mint", "svc", HOST, "--secret", "s", "--cookiejar", str(jar_path))[0] == 0
    jar = http.cookiejar.MozillaCookieJar()
    jar.load(str(jar_path))
    assert [c.name for c in jar] == ["webauthn"]
    code, _, err = run("client", "add", "long", "--max-session-ttl", "100000", "--absolute-lifetime", "100000")
    assert code == 0 and ": warning:" not in err and "note:" not in err


@pytest.mark.parametrize("value, warned", [("86400.0", False), ("0", True), ("lots", True)])
def test_ceiling_values(run, registry, monkeypatch, value, warned):
    monkeypatch.setenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", value)
    code, _, err = run("client", "add", "svc", "--absolute-lifetime", "90000")
    assert code == 0
    assert ("ignoring CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS" in err) == warned
    assert "above the server's ceiling (86400 s" in err


# checks on existing entries and other clients

def test_hand_written_string_lifetimes_stay_editable(run, registry):
    registry.write_text(json.dumps({"version": "1", "clients": {"hand": {
        "adapter": {"name": "client_secret", "client_secret_hash": "bcrypt:x"},
        "allowed_grant_types": ["client_credentials"], "allowed_resources": [RESOURCE],
        "max_session_ttl_seconds": "3600", "absolute_session_lifetime_seconds": "7200"}}}))
    code, _, err = run("client", "update", "hand", "--desc", "edited")
    assert code == 0, err
    assert read(registry)["clients"]["hand"]["desc"] == "edited"


def test_lifetimes_checked_only_for_client_credentials(run, registry):
    code, _, err = run("client", "add", "cli", "--public", "--max-session-ttl", "90000")
    assert code == 0 and "note:" not in err and ": warning:" not in err


def test_client_credentials_needs_allowed_resources(run, registry):
    code, _, err = run("client", "add", "svc", "--resources", "")
    assert code == 1 and "needs at least one allowed resource" in err
    assert run("client", "add", "pub", "--public", "--resources", "")[0] == 0


def test_confidential_client_without_adapter_warned(run, registry):
    registry.write_text(json.dumps({"version": "1", "clients": {"odd": {
        "allowed_grant_types": ["device_code"], "allowed_resources": [RESOURCE]}}}))
    code, _, err = run("client", "update", "odd", "--desc", "x")
    assert code == 0 and "neither public nor has an adapter" in err


def test_auth_methods_case_insensitive(run, registry):
    assert run("client", "add", "svc", "--auth-methods", "Client_Secret_Basic")[0] == 0
    assert read(registry)["clients"]["svc"]["allowed_auth_methods"] == ["client_secret_basic"]
    assert run("client", "set-field", "svc", "allowed_auth_methods", '["CLIENT_SECRET_POST"]')[0] == 0


@pytest.mark.parametrize("host, domain", [("[::1]:8443", "::1"), ("[2001:db8::1]", "2001:db8::1"),
                                          ("h.example.org:8443", "h.example.org"), ("localhost", "localhost")])
def test_cookie_domain(manage, host, domain):
    assert manage.cookie_domain(host) == domain


def test_option_after_action_overrides_option_before_group(manage, registry, tmp_path, capsys):
    other = tmp_path / "other.json"
    assert manage.main(["--registry", str(registry), "client", "add", "svc", "--registry", str(other)]) == 0
    capsys.readouterr()
    assert not registry.exists() and "svc" in json.loads(other.read_text())["clients"]


# when the server sees a change (CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL)

@pytest.fixture
def configured(registry, monkeypatch, manage, capsys):
    """Run commands against the registry the server configuration names (no --registry),
    with the reload interval given; returns (run, sleeps)."""
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_FILE", str(registry))
    sleeps = []
    monkeypatch.setattr(manage.time, "sleep", sleeps.append)
    gensalt = manage.bcrypt.gensalt
    monkeypatch.setattr(manage.bcrypt, "gensalt", lambda: gensalt(rounds=4))

    def run_configured(*argv, interval=None):
        if interval is None:
            monkeypatch.delenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", raising=False)
        else:
            monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", interval)
        code = manage.main(list(argv))
        out, err = capsys.readouterr()
        return code, out, err
    return run_configured, sleeps


def test_note_when_the_server_reloads(configured):
    run_configured, sleeps = configured
    code, _, err = run_configured("client", "add", "svc", interval="2")
    assert code == 0 and "note: the server reloads the registry within 2 s" in err
    assert sleeps == []


def test_note_when_the_server_does_not_reload(configured):
    run_configured, _ = configured
    code, _, err = run_configured("client", "add", "svc")
    assert code == 0 and "the server does not reload the registry" in err and "restart it" in err


def test_no_note_for_another_registry(run, registry, monkeypatch):
    """A registry given with --registry may belong to a server configured elsewhere."""
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", "0")
    code, _, err = run("client", "add", "svc")
    assert code == 0 and "note:" not in err


def test_wait(configured):
    run_configured, sleeps = configured
    code, _, err = run_configured("client", "add", "svc", "--wait", interval="2")
    assert code == 0 and sleeps == [2.5] and "waiting 2.5 s" in err
    # no change, no wait
    run_configured("client", "enable", "svc", "--wait", interval="2")
    assert sleeps == [2.5]


def test_wait_works_for_any_registry(run, registry, monkeypatch, manage):
    """--wait is the operator's request: it uses the configured interval whichever file
    is written (in CI the registry is often given with --registry)."""
    sleeps = []
    monkeypatch.setattr(manage.time, "sleep", sleeps.append)
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", "1")
    assert run("client", "add", "svc", "--wait")[0] == 0
    assert sleeps == [1.5]


def test_wait_refused_when_reloading_is_off(configured, registry):
    run_configured, sleeps = configured
    code, _, err = run_configured("client", "add", "svc", "--wait")
    assert code == 1 and "--wait needs the server's CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL" in err
    assert not registry.exists() and sleeps == []


def test_invalid_reload_interval_warned(configured):
    run_configured, _ = configured
    code, _, err = run_configured("client", "add", "svc", interval="NaN")
    assert code == 0 and "the server would not start with it" in err and "note:" not in err


def test_default_resource_from_server_configuration(run, registry, monkeypatch):
    monkeypatch.setenv("CREDENZA_LEGACY_DEFAULT_RESOURCE", "urn:example:all")
    assert run("client", "add", "svc")[0] == 0
    entry = read(registry)["clients"]["svc"]
    assert entry["allowed_resources"] == ["urn:example:all"] == entry["default_resources"]


# robot add (ADR-0010 Sections 3.4, 3.7)

ROBOT_HOST = "catalog.example.org"


def robot_cc(cred_path, host=ROBOT_HOST):
    doc = json.loads(Path(cred_path).read_text())
    assert doc["version"] == 1
    return doc["hosts"][host]


def test_robot_add_inline(run, registry, tmp_path):
    cred = tmp_path / "home" / ".deriva" / "client-credentials.json"
    code, out, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred),
                         "--claims", '{"roles":["curator"]}')
    assert code == 0 and out == ""
    entry = read(registry)["clients"]["robot1"]
    assert "kind" not in entry
    assert entry["max_session_ttl_seconds"] == entry["absolute_session_lifetime_seconds"] == 86400
    assert entry["allowed_grant_types"] == ["client_credentials"]
    cc = robot_cc(cred)
    assert set(cc) == {"client_id", "auth_method", "client_secret", "resource"}
    assert cc["client_id"] == "robot1" and cc["auth_method"] == "client_secret_basic"
    assert cc["resource"] == [RESOURCE]
    assert verifies(cc["client_secret"], entry)
    assert cc["client_secret"] not in out + err  # never printed
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(cred).st_mode) == 0o600
    _, out, _ = run("client", "list")
    assert out.splitlines()[1].split()[:3] == ["robot1", "client_secret", "client_credentials"]


def test_robot_add_secret_out(run, registry, tmp_path):
    cred = tmp_path / "cred.json"
    secret_file = tmp_path / "secrets" / "robot1"
    code, out, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred),
                         "--secret-out", str(secret_file), "--token-url", "https://auth.example.org/authn/token")
    assert code == 0 and out == ""
    cc = robot_cc(cred)
    assert "client_secret" not in cc and cc["client_secret_file"] == str(secret_file.resolve())
    assert cc["token_url"] == "https://auth.example.org/authn/token"
    secret = secret_file.read_text().strip()
    assert verifies(secret, read(registry)["clients"]["robot1"]) and secret not in err
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o600


def test_robot_lifetimes(run, registry, tmp_path, monkeypatch):
    cred = str(tmp_path / "cred.json")
    monkeypatch.setenv("CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS", "604800")
    assert run("robot", "add", "r1", ROBOT_HOST, "--client-credentials-file", cred)[0] == 0
    entry = read(registry)["clients"]["r1"]
    # the server's ceiling, not a fixed 86400: robots renew as seldom as the server allows
    assert entry["absolute_session_lifetime_seconds"] == entry["max_session_ttl_seconds"] == 604800
    assert run("robot", "add", "r2", ROBOT_HOST, "--client-credentials-file", cred, "--absolute-lifetime", "3600")[0] == 0
    assert read(registry)["clients"]["r2"]["max_session_ttl_seconds"] == 3600
    code, _, err = run("robot", "add", "r3", ROBOT_HOST, "--client-credentials-file", cred, "--absolute-lifetime", "3600",
                       "--max-session-ttl", "7200")
    assert code == 1 and "longer than the absolute lifetime" in err


def test_robot_add_merges_client_credentials_file(run, registry, tmp_path):
    cred = tmp_path / "cc.json"
    other = {"client_id": "other", "client_secret_file": "/run/secrets/other", "future_key": 1}
    cred.write_text(json.dumps({"version": 1, "future_top_level": "kept", "hosts": {"other.example.org": other}}))
    assert run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred))[0] == 0
    doc = json.loads(cred.read_text())
    assert doc["future_top_level"] == "kept"  # writers keep keys they do not know
    assert doc["hosts"]["other.example.org"] == other
    assert robot_cc(cred)["client_id"] == "robot1"


@pytest.mark.parametrize("content, message", [
    ({"version": 2, "hosts": {}}, "has version 2"),
    ({"hosts": {}}, "has version None"),
    ({"version": 1, "hosts": []}, "no hosts object"),
])
def test_robot_add_refuses_unknown_client_credentials_file(run, registry, tmp_path, content, message):
    cred = tmp_path / "cc.json"
    cred.write_text(json.dumps(content))
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred))
    assert code == 1 and message in err
    assert not registry.exists()  # refused before registering
    assert json.loads(cred.read_text()) == content


def test_robot_add_default_client_credentials_file(run, registry, tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    assert run("robot", "add", "robot1", ROBOT_HOST)[0] == 0
    assert robot_cc(home / ".deriva" / "client-credentials.json")["client_id"] == "robot1"
    assert not (home / ".deriva" / "credential.json").exists()  # the token store is not touched


def test_robot_add_export(run, registry, tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    bundle_path = tmp_path / "robot1.bundle"
    code, out, err = run("robot", "add", "robot1", ROBOT_HOST, "--export", str(bundle_path))
    assert code == 0 and out == ""
    bundle = json.loads(bundle_path.read_text())
    assert bundle["version"] == 1 and bundle["hostname"] == ROBOT_HOST
    assert bundle["token_url"] == f"https://{ROBOT_HOST}/authn/token"
    assert verifies(bundle["client-credentials"]["client_secret"], read(registry)["clients"]["robot1"])
    assert "install-robot" in err
    assert not (home / ".deriva").exists()  # no local files
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(bundle_path).st_mode) == 0o600


@pytest.mark.parametrize("extra", [["--client-credentials-file", "c.json"], ["--secret-out", "s"], ["--owner", "x"],
                                   ["--check"]])
def test_robot_add_export_exclusive(run, registry, extra):
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--export", "b.json", *extra)
    assert code == 1 and "--export writes a bundle" in err
    assert not registry.exists()


def test_robot_add_rolls_back_when_files_fail(run, registry, tmp_path, manage, monkeypatch):
    run("client", "add", "existing")
    secret_file = tmp_path / "robot.secret"

    def broken(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(manage, "merge_client_credentials", broken)
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c.json"),
                       "--secret-out", str(secret_file))
    assert code == 1 and "disk full" in err and "removed robot robot1" in err
    assert set(read(registry)["clients"]) == {"existing"}
    assert not secret_file.exists()


def test_robot_add_owner_refused(run, registry, tmp_path):
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c"),
                       "--owner", "nobody")
    assert code == 1
    expected = "not supported on Windows" if sys.platform == "win32" else "needs root"
    assert expected in err
    assert not registry.exists()


def test_mint_owner_checks(run, token_endpoint, tmp_path):
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--owner", "nobody")
    assert code == 1 and "--owner applies to files written with --deriva-cred or --cookiejar" in err
    code, _, err = run("token", "mint", "svc", HOST, "--secret", "s", "--owner", "nobody",
                       "--cookiejar", str(tmp_path / "jar"))
    assert code == 1
    assert ("not supported on Windows" if sys.platform == "win32" else "needs root") in err
    assert not token_endpoint.called  # refused before getting a token


def test_robot_add_existing_client_refused(run, registry, tmp_path):
    run("client", "add", "robot1")
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c"))
    assert code == 1 and "already exists" in err


# robot add --check

@pytest.fixture
def fake_clock(manage, monkeypatch):
    """time.monotonic advanced by time.sleep, so retry loops run instantly."""
    now = [1000.0]
    monkeypatch.setattr(manage.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(manage.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    return now


def mock_robot_endpoints(requests_mock, token_responses):
    token = requests_mock.post(f"https://{ROBOT_HOST}/authn/token", token_responses)
    session = requests_mock.get(f"https://{ROBOT_HOST}/authn/session",
                                json={"client": {"id": "urn:credenza:client:auth:client_secret:robot1"},
                                      "attributes": [{"id": "curator"}]})
    revoke = requests_mock.post(f"https://{ROBOT_HOST}/authn/revoke", status_code=200)
    return token, session, revoke


def test_robot_check_retries_until_reloaded(run, registry, tmp_path, requests_mock, fake_clock):
    token, session, revoke = mock_robot_endpoints(requests_mock, [
        {"status_code": 401, "json": {"error": "unauthorized", "message": "unauthorized_client"}},
        {"status_code": 200, "json": {"access_token": "robot-tok", "expires_in": 86400}},
    ])
    cred = tmp_path / "cred.json"
    code, out, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred), "--check")
    assert code == 0, err
    assert token.call_count == 2
    assert json.loads(out)["client"]["id"].endswith(":robot1")
    assert session.last_request.headers["Authorization"] == "Bearer robot-tok"
    assert parse_qs(session.last_request.query) == {"resource": [RESOURCE]}
    # minted with the secret read back from the credential file, and the token revoked
    secret = robot_cc(cred)["client_secret"]
    assert token.last_request.headers["Authorization"] == "Basic " + base64.b64encode(
        f"robot1:{secret}".encode()).decode()
    assert parse_qs(revoke.last_request.text) == {"token": ["robot-tok"]}
    assert secret not in out + err


def test_robot_check_times_out(run, registry, tmp_path, requests_mock, fake_clock):
    token, _, _ = mock_robot_endpoints(requests_mock, [{"status_code": 401, "json": {"error": "unauthorized"}}])
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c.json"),
                       "--check", "--check-timeout", "3")
    assert code == 1 and "robot check failed" in err and "restart it" in err
    assert 2 <= token.call_count <= 5
    assert "robot1" in read(registry)["clients"]  # the robot itself is set up


def test_robot_check_fails_fast_when_server_does_not_reload(run, registry, tmp_path, monkeypatch, requests_mock):
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_FILE", str(registry))  # the registry written is the server's
    token, _, _ = mock_robot_endpoints(requests_mock, [{"status_code": 401, "json": {}}])
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c.json"), "--check")
    assert code == 1 and "cannot be checked yet" in err and "restart it" in err
    assert token.call_count == 0
    assert "robot1" in read(registry)["clients"]


def test_robot_check_success_skips_the_reload_note(run, registry, tmp_path, monkeypatch, requests_mock, fake_clock):
    """A passed check shows the server already uses the robot; a reload note after it is noise."""
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_FILE", str(registry))
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", "1")
    mock_robot_endpoints(requests_mock, [{"status_code": 200, "json": {"access_token": "t", "expires_in": 60}}])
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "a.json"),
                       "--check")
    assert code == 0 and "robot robot1 checked" in err and "note:" not in err
    code, _, err = run("robot", "add", "robot2", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "b.json"))
    assert code == 0 and "note: the server reloads the registry within 1 s" in err


def test_robot_check_does_not_retry_other_errors(run, registry, tmp_path, requests_mock, fake_clock):
    token, _, _ = mock_robot_endpoints(requests_mock, [{"status_code": 403, "json": {"error": "access_denied"}}])
    code, _, err = run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "c.json"), "--check")
    assert code == 1 and "HTTP 403" in err and token.call_count == 1


# client rotate-secret with targets

def test_rotate_secret_into_credential_file(run, registry, tmp_path):
    cred = tmp_path / "cred.json"
    run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred))
    old = robot_cc(cred)["client_secret"]
    code, out, err = run("client", "rotate-secret", "robot1", "--client-credentials-file", str(cred))
    assert code == 0 and out == ""  # not printed
    new = robot_cc(cred)["client_secret"]
    assert new != old and verifies(new, read(registry)["clients"]["robot1"]) and new not in err


def test_rotate_secret_refuses_to_leave_a_secret_file_stale(run, registry, tmp_path):
    """An entry that reads its secret from a file must have that file updated too;
    otherwise the robot breaks at its next renewal. Refused before anything changes."""
    cred = tmp_path / "cred.json"
    secret_file = tmp_path / "robot1.secret"
    run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(cred), "--secret-out", str(secret_file))
    before = registry.read_text(encoding="utf-8")
    code, _, err = run("client", "rotate-secret", "robot1", "--client-credentials-file", str(cred))
    assert code == 1 and "read the secret from" in err and "add --secret-out" in err
    assert registry.read_text(encoding="utf-8") == before

    code, out, _ = run("client", "rotate-secret", "robot1", "--client-credentials-file", str(cred),
                       "--secret-out", str(secret_file))
    assert code == 0 and out == ""
    assert verifies(secret_file.read_text().strip(), read(registry)["clients"]["robot1"])
    assert "client_secret" not in robot_cc(cred)  # still file-based


def test_rotate_secret_missing_entry_changes_nothing(run, registry, tmp_path):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    cred = tmp_path / "cred.json"
    cred.write_text("{}")
    code, _, err = run("client", "rotate-secret", "svc", "--client-credentials-file", str(cred))
    assert code == 1 and "no entry for svc" in err
    assert registry.read_text(encoding="utf-8") == before


def test_rotate_secret_secret_out_and_export(run, registry, tmp_path):
    run("robot", "add", "robot1", ROBOT_HOST, "--client-credentials-file", str(tmp_path / "cred.json"))
    secret_file = tmp_path / "robot1.secret"
    bundle = tmp_path / "robot1.bundle"
    code, out, _ = run("client", "rotate-secret", "robot1", "--secret-out", str(secret_file),
                       "--export", str(bundle), "--hostname", ROBOT_HOST)
    assert code == 0 and out == ""
    secret = secret_file.read_text().strip()
    assert verifies(secret, read(registry)["clients"]["robot1"])
    assert json.loads(bundle.read_text())["client-credentials"]["client_secret"] == secret


@pytest.mark.parametrize("argv, message", [
    (["--export", "b.json"], "--export needs --hostname"),
    (["--hostname", ROBOT_HOST], "apply to --export"),
    (["--owner", "x"], "--owner applies to files"),
])
def test_rotate_secret_target_option_refusals(run, registry, argv, message):
    run("client", "add", "svc")
    before = registry.read_text(encoding="utf-8")
    code, _, err = run("client", "rotate-secret", "svc", *argv)
    assert code == 1 and message in err
    assert registry.read_text(encoding="utf-8") == before


# session list, session revoke, client disable --revoke-sessions (ADR-0010 Section 3.9)

STORE_SETTINGS = ("CREDENZA_STORAGE_BACKEND", "CREDENZA_STORAGE_BACKEND_URL", "CREDENZA_STORAGE_BACKEND_KWARGS",
                  "CREDENZA_ENCRYPT_SESSION_DATA", "CREDENZA_ENCRYPTION_KEY", "CREDENZA_ENCRYPTION_KEY_FILE",
                  "CREDENZA_SESSION_TTL", "CREDENZA_AUDIT_USE_SYSLOG")


SERVER_KEY = "0123456789abcdef"   # AES-128
OTHER_KEY = "fedcba9876543210"


def open_store():
    """A session store on the configured backend, as the server would open it."""
    return create_session_store(env_config.read_env_config())


@pytest.fixture
def store(registry, tmp_path, monkeypatch):
    """The server's session store: SQLite in the test directory, unencrypted; audit
    events go to stderr."""
    for name in STORE_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CREDENZA_STORAGE_BACKEND", "sqlite")
    monkeypatch.setenv("CREDENZA_STORAGE_BACKEND_URL", str(tmp_path / "sessions.sqlite"))
    monkeypatch.setenv("CREDENZA_AUDIT_USE_SYSLOG", "false")
    monkeypatch.setenv("CREDENZA_OIDC_IDP_PROFILES_FILE", str(tmp_path / "no-profiles.json"))  # default claim maps
    store = open_store()
    store.list_session_ids()  # creates the database file, as a running server would have
    return store


@pytest.fixture
def audited(manage, monkeypatch):
    events = []
    monkeypatch.setattr(manage, "audit_event", lambda event, **kw: events.append((event, kw)))
    return events


def client_session(store, client_id, *, legacy=False, session_type=None, lifetime=3600):
    """A session issued to client_id, as the client_credentials grant creates it; legacy
    records the client only in the adapter's auth_context, as sessions did before
    ISSUED_TO_CLIENT. Returns (session_id, session_key)."""
    metadata = {"auth_context": {"client_id": client_id}}
    if not legacy:
        metadata[ISSUED_TO_CLIENT] = client_id
    sid = store.generate_session_id()
    key, _ = store.create_session(sid, session_type or SessionType.SERVICE, access_token="upstream",
                                  userinfo={"sub": f"urn:credenza:client:auth:client_secret:{client_id}"},
                                  realm="default", allowed_resources=[RESOURCE], metadata=metadata,
                                  session_ttl=1800, absolute_session_lifetime_secs=lifetime)
    return sid, key


LIST_COLUMNS = ["session_id", "type", "identity", "client", "created_at", "age", "last_activity",
                "idle_expires_at", "absolute_expires_at"]


def listed(out):
    lines = out.splitlines()
    assert lines[0].split() == LIST_COLUMNS
    return {line.split()[0]: line.split() for line in lines[1:]}


def person_session(store, session_type, *, iss="https://idp.example.org", sub="u1", client=None,
                   realm="default", userinfo=None):
    """A person's session (browser, device or derived); client is the client it was issued to."""
    sid = store.generate_session_id()
    metadata = {ISSUED_TO_CLIENT: client} if client else {}
    key, _ = store.create_session(sid, session_type, access_token="upstream",
                                  userinfo=userinfo or {"iss": iss, "sub": sub}, realm=realm,
                                  allowed_resources=[RESOURCE], metadata=metadata, session_ttl=1800,
                                  absolute_session_lifetime_secs=3600)
    return sid, key


def test_session_list_by_client(run, store):
    mine = [client_session(store, "robot1")[0], client_session(store, "robot1", legacy=True)[0],
            client_session(store, "robot1", session_type=SessionType.DEVICE)[0]]  # any type issued to it
    others = [client_session(store, "robot2")[0],
              person_session(store, SessionType.USER)[0],                          # a browser login: no client
              client_session(store, "robot1", lifetime=-1)[0]]                     # past its absolute lifetime
    code, out, err = run("session", "list", "--client", "robot1")
    assert code == 0, err
    rows = listed(out)
    assert set(rows) == set(mine) and not any(sid in out for sid in others)
    assert rows[mine[0]][1:4] == ["service", "urn:credenza:client:auth:client_secret:robot1", "robot1"]
    assert rows[mine[2]][1] == "device"
    assert "3 live session(s) of client robot1" in err


def test_session_revoke_by_client(run, store, audited):
    mine = [client_session(store, "robot1"), client_session(store, "robot1", legacy=True)]
    others = [client_session(store, "robot2"), person_session(store, SessionType.USER)]
    code, out, err = run("session", "revoke", "--client", "robot1")
    assert code == 0 and out == "", err
    for sid, key in mine:
        assert store.read_session_data(sid) is None
        assert store.get_session_id_for_session_key(key) is None  # the token no longer resolves
    for sid, _ in others:
        assert store.read_session_data(sid) is not None
    assert [event for event, _ in audited] == ["session_revoked_by_operator"] * 2
    assert {kw["session_id"] for _, kw in audited} == {sid for sid, _ in mine}
    _, kw = audited[0]
    assert kw["client_id"] == "robot1" and kw["session_type"] == "service" and kw["selected_by"] == "client"
    assert kw["tool"] == "credenza-manage" and kw["operator"] and kw["upstream_tokens_revoked"] is False
    assert kw["sub"] == "urn:credenza:client:auth:client_secret:robot1"
    assert "revoked 2 session(s) of client robot1" in err and "can still get new tokens" in err
    assert "upstream IdP tokens" not in err  # no login sessions among them


def test_session_list_and_revoke_by_identity(run, store, audited):
    """A person's sessions of every type: a browser login, a device login, and a session
    derived from them by an intermediary."""
    mine = [person_session(store, SessionType.USER),
            person_session(store, SessionType.DEVICE, client="deriva-py"),
            person_session(store, SessionType.DERIVED, client="mcp-server")]
    others = [person_session(store, SessionType.USER, sub="u2"),
              person_session(store, SessionType.USER, iss="https://other-idp.example.org"),
              client_session(store, "robot1")]
    code, out, err = run("session", "list", "--identity", "https://idp.example.org/u1")
    assert code == 0, err
    rows = listed(out)
    assert set(rows) == {sid for sid, _ in mine}
    assert sorted(row[1] for row in rows.values()) == ["derived", "device", "user"]
    assert {row[3] for row in rows.values()} == {"-", "deriva-py", "mcp-server"}

    code, _, err = run("session", "revoke", "--identity", "https://idp.example.org/u1")
    assert code == 0, err
    assert all(store.read_session_data(sid) is None for sid, _ in mine)
    assert all(store.read_session_data(sid) is not None for sid, _ in others)
    assert {kw["identity"] for _, kw in audited} == {"https://idp.example.org/u1"}
    assert {kw["selected_by"] for _, kw in audited} == {"identity"}
    assert "upstream IdP tokens those login sessions held were not revoked" in err
    assert "can sign in again" in err


def test_identity_follows_the_realms_claim_map(run, store, tmp_path, monkeypatch):
    """A realm whose profile maps sub from another claim (used when the userinfo has no
    canonical sub): the identity is worked out from the server's IdP profiles, as the
    server works it out."""
    profiles = tmp_path / "oidc_idp_profiles.json"
    profiles.write_text(json.dumps({"custom": {"claim_map_overrides": {"sub": ["uid"]}}}))
    sid, _ = person_session(store, SessionType.USER, realm="custom",
                            userinfo={"iss": "https://idp.example.org", "uid": "alice"})
    code, out, _ = run("session", "list", "--identity", "https://idp.example.org/alice")
    assert code == 0 and listed(out) == {}  # without the server's profiles, no sub is found
    monkeypatch.setenv("CREDENZA_OIDC_IDP_PROFILES_FILE", str(profiles))
    code, out, _ = run("session", "list", "--identity", "https://idp.example.org/alice")
    assert code == 0 and set(listed(out)) == {sid}


def test_session_revoke_by_id(run, store, audited):
    first, _ = person_session(store, SessionType.USER)
    second, _ = client_session(store, "robot1")
    kept, _ = client_session(store, "robot1")
    code, _, err = run("session", "revoke", "--session", first, second, "no-such-session")
    assert code == 0, err
    assert store.read_session_data(first) is None and store.read_session_data(second) is None
    assert store.read_session_data(kept) is not None
    assert {kw["session_id"] for _, kw in audited} == {first, second}
    assert {kw["selected_by"] for _, kw in audited} == {"session"}
    assert "no live session no-such-session" in err and "revoked 2 of the sessions named" in err


@pytest.mark.parametrize("action", ["list", "revoke"])
def test_session_commands_need_one_selector(run, store, action):
    with pytest.raises(SystemExit):
        run("session", action)
    with pytest.raises(SystemExit):
        run("session", action, "--client", "robot1", "--identity", "x")


def test_session_revoke_with_none(run, store, audited):
    code, _, err = run("session", "revoke", "--client", "robot1")
    assert code == 0 and "no live sessions of client robot1" in err and audited == []


def test_session_revoke_deletes_a_session_written_back(run, store, audited, monkeypatch):
    """A PUT /session already under way can write a just-deleted session back; the
    revoke checks and deletes it again."""
    sid, _ = client_session(store, "robot1")
    real_delete = SessionStore.delete_session
    calls = []

    def first_delete_is_undone(self, session_id):
        calls.append(session_id)
        if len(calls) > 1:
            real_delete(self, session_id)
    monkeypatch.setattr(SessionStore, "delete_session", first_delete_is_undone)
    code, _, err = run("session", "revoke", "--client", "robot1")
    assert code == 0 and "written back while being revoked" in err
    assert calls == [sid, sid] and store.read_session_data(sid) is None


def test_session_commands_refuse_the_memory_backend(run, store, monkeypatch):
    monkeypatch.setenv("CREDENZA_STORAGE_BACKEND", "memory")
    for action in ("list", "revoke"):
        code, _, err = run("session", action, "--client", "robot1")
        assert code == 1 and "Memory backend" in err


def test_session_commands_refuse_a_missing_sqlite_database(run, store, tmp_path, monkeypatch):
    missing = tmp_path / "elsewhere" / "sessions.sqlite"
    monkeypatch.setenv("CREDENZA_STORAGE_BACKEND_URL", str(missing))
    code, _, err = run("session", "list", "--client", "robot1")
    assert code == 1 and "does not exist here" in err
    assert not missing.parent.exists()  # nothing created


def test_session_commands_read_an_encrypted_store(run, store, monkeypatch):
    monkeypatch.setenv("CREDENZA_ENCRYPT_SESSION_DATA", "true")
    monkeypatch.setenv("CREDENZA_ENCRYPTION_KEY", SERVER_KEY)
    encrypted = open_store()
    sid, _ = client_session(encrypted, "robot1")
    code, out, _ = run("session", "list", "--client", "robot1")
    assert code == 0 and sid in out


def test_wrong_encryption_key_refused_and_nothing_deleted(run, store, audited, monkeypatch):
    monkeypatch.setenv("CREDENZA_ENCRYPT_SESSION_DATA", "true")
    monkeypatch.setenv("CREDENZA_ENCRYPTION_KEY", SERVER_KEY)
    encrypted = open_store()
    sid, _ = client_session(encrypted, "robot1")
    monkeypatch.setenv("CREDENZA_ENCRYPTION_KEY", OTHER_KEY)
    for action in ("list", "revoke"):
        code, _, err = run("session", action, "--client", "robot1")
        assert code == 1 and "probably not the server's" in err and "nothing was changed" in err
    assert encrypted.read_session_data(sid) is not None  # the server's session survives
    assert audited == []


def test_an_unreadable_record_is_skipped(run, store):
    sid, _ = client_session(store, "robot1")
    store.backend.setex(store._key("corrupt"), "not json", 600)
    code, out, err = run("session", "list", "--client", "robot1")
    assert code == 0 and sid in out and "1 session record(s) could not be read" in err
    assert store.backend.get(store._key("corrupt")) is not None  # left for the server to deal with


@pytest.fixture
def reloading_server(registry, store, manage, monkeypatch):
    """The registry written is the one the server configuration names, reloaded every second."""
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_FILE", str(registry))
    monkeypatch.setenv("CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL", "1")
    sleeps = []
    monkeypatch.setattr(manage.time, "sleep", sleeps.append)
    return sleeps


def test_disable_revoke_sessions(run, registry, store, audited, reloading_server):
    run("client", "add", "robot1")
    sid, _ = client_session(store, "robot1")
    other, _ = client_session(store, "robot2")
    code, _, err = run("client", "disable", "robot1", "--revoke-sessions")
    assert code == 0, err
    assert read(registry)["clients"]["robot1"]["enabled"] is False
    assert reloading_server == [1.5]  # the server saw the disable before the revoke
    assert store.read_session_data(sid) is None and store.read_session_data(other) is not None
    assert [kw["session_id"] for _, kw in audited] == [sid]
    assert err.index("disabled") < err.index("revoked 1 session(s)")


@pytest.mark.parametrize("settings, message", [
    ({"CREDENZA_CLIENT_REGISTRY_RELOAD_INTERVAL": "0"}, "restart the server, then run session revoke"),
    ({"CREDENZA_CLIENT_REGISTRY_FILE": "/elsewhere/client_registry.json"}, "needs the registry the server"),
    ({"CREDENZA_STORAGE_BACKEND": "memory"}, "Memory backend"),
])
def test_disable_revoke_sessions_refused_before_any_change(run, registry, store, audited, reloading_server,
                                                          monkeypatch, settings, message):
    run("client", "add", "robot1")
    sid, _ = client_session(store, "robot1")
    before = registry.read_text(encoding="utf-8")
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    code, _, err = run("client", "disable", "robot1", "--revoke-sessions")
    assert code == 1 and message in err
    assert registry.read_text(encoding="utf-8") == before  # still enabled
    assert store.read_session_data(sid) is not None and audited == []


def test_disable_without_revoke_leaves_sessions(run, registry, store, audited):
    run("client", "add", "robot1")
    sid, _ = client_session(store, "robot1")
    assert run("client", "disable", "robot1")[0] == 0
    assert store.read_session_data(sid) is not None and audited == []
