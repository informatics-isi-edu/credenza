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
"""Client registry hot-reload (ADR-0010 Section 3.5): get_client_registry()."""
import base64
import json
import logging
import os
import sys
import time

import pytest

from credenza.api.auth.client.client_registry import load_client_registry
from credenza.api.common.grant_type import GrantType
import credenza.rest.helpers as helpers_mod
import credenza.rest.token as token_mod
from credenza.rest.helpers import client_registry_stamp, get_client_registry

INTERVAL = 2.0
SECRET = "s3cret-value"
RESOURCE = "urn:deriva:rest:service:all"


def client_spec(**overrides):
    spec = {
        "adapter": {"name": "client_secret", "client_secret": SECRET},
        "allowed_grant_types": ["client_credentials"],
        "allowed_auth_methods": ["client_secret_basic"],
        "allowed_resources": [RESOURCE],
        "default_resources": [RESOURCE],
    }
    spec.update(overrides)
    return spec


def write_registry(path, clients, bump_ns=0):
    """Write a registry file and give it a distinct mtime.

    Two writes in quick succession can land on the same mtime, so each write moves
    the mtime forward explicitly.
    """
    path.write_text(json.dumps({"version": "1", "clients": clients}))
    if bump_ns:
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + bump_ns))


def elapse(app):
    """Make the next get_client_registry() call due for a check."""
    app.config["_CLIENT_REGISTRY_CHECKED_AT"] = time.monotonic() - INTERVAL - 1


def audit_events(caplog, event):
    return [r.msg for r in caplog.records if isinstance(r.msg, dict) and r.msg.get("event") == event]


@pytest.fixture
def registry_app(app, tmp_path):
    """The shared app fixture with a file-backed registry loaded as create_app() does."""
    path = tmp_path / "client_registry.json"
    write_registry(path, {"alpha": client_spec()})
    app.config["CLIENT_REGISTRY_FILE"] = str(path)
    app.config["_CLIENT_REGISTRY_STAMP"] = client_registry_stamp(str(path))
    app.config["CLIENT_REGISTRY"] = load_client_registry(str(path))
    app.config["CLIENT_REGISTRY_RELOAD_INTERVAL"] = INTERVAL
    app.config["_CLIENT_REGISTRY_CHECKED_AT"] = time.monotonic()
    app.config.setdefault("IDP_CLAIM_MAPS", {})
    if "token" not in app.blueprints:
        app.register_blueprint(token_mod.token_blueprint)
    app.registry_path = path
    return app


def test_disabled_by_default_never_reloads(registry_app):
    app = registry_app
    app.config["CLIENT_REGISTRY_RELOAD_INTERVAL"] = 0
    original = app.config["CLIENT_REGISTRY"]
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)
    elapse(app)
    assert get_client_registry(app) is original
    assert "beta" not in get_client_registry(app).clients


def test_change_not_seen_before_interval(registry_app):
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)
    assert get_client_registry(app) is original


def test_change_seen_after_interval(registry_app, caplog):
    app = registry_app
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)
    elapse(app)
    with caplog.at_level(logging.INFO):
        reloaded = get_client_registry(app)
    assert set(reloaded.clients) == {"alpha", "beta"}
    assert app.config["CLIENT_REGISTRY"] is reloaded
    [event] = audit_events(caplog, "client_registry_reloaded")
    assert event["client_count"] == 2
    assert event["path"] == str(app.registry_path)


def test_unchanged_mtime_does_not_reload(registry_app, caplog):
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    elapse(app)
    with caplog.at_level(logging.INFO):
        assert get_client_registry(app) is original
    assert not audit_events(caplog, "client_registry_reloaded")


def test_older_mtime_also_reloads(registry_app):
    """Any mtime change reloads, e.g. a .bak restored with its original timestamp."""
    app = registry_app
    write_registry(app.registry_path, {"gamma": client_spec()}, bump_ns=-10**9)
    elapse(app)
    assert set(get_client_registry(app).clients) == {"gamma"}


def test_change_with_unchanged_mtime_detected(registry_app):
    """A rewrite within one timestamp tick keeps the mtime; the size still differs."""
    app = registry_app
    before = os.stat(app.registry_path)
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()})
    os.utime(app.registry_path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert os.stat(app.registry_path).st_mtime_ns == before.st_mtime_ns
    elapse(app)
    assert "beta" in get_client_registry(app).clients


def test_invalid_file_keeps_last_good_and_reports_once(registry_app, caplog):
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    app.registry_path.write_text("{not json")
    st = os.stat(app.registry_path)
    os.utime(app.registry_path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))

    with caplog.at_level(logging.INFO):
        elapse(app)
        assert get_client_registry(app) is original
        elapse(app)
        assert get_client_registry(app) is original
    [failed] = audit_events(caplog, "client_registry_reload_failed")
    assert failed["path"] == str(app.registry_path)
    assert failed["error_type"]

    # fixing the file (a new mtime) is picked up at the next check
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=2 * 10**9)
    elapse(app)
    assert "beta" in get_client_registry(app).clients


@pytest.mark.skipif(sys.platform == "win32", reason="st_ctime is the creation time on Windows")
def test_unreadable_file_retried_after_permission_fix(registry_app, caplog, monkeypatch):
    """A file the server cannot read is retried once its mode, owner or SELinux label is
    fixed, though its contents and mtime are unchanged: the fix changes only the ctime."""
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)

    def unreadable(path, missing_ok=True):
        raise PermissionError(13, "Permission denied", path)

    monkeypatch.setattr(helpers_mod, "load_client_registry", unreadable)
    elapse(app)
    with caplog.at_level(logging.INFO):
        assert get_client_registry(app) is original
    [failed] = audit_events(caplog, "client_registry_reload_failed")
    assert failed["error_type"] == "PermissionError"

    # the fix: readable again, and a metadata-only change to the file
    monkeypatch.undo()
    before = os.stat(app.registry_path)
    deadline = time.monotonic() + 2
    while os.stat(app.registry_path).st_ctime_ns == before.st_ctime_ns and time.monotonic() < deadline:
        time.sleep(0.01)
        os.chmod(app.registry_path, before.st_mode)
    after = os.stat(app.registry_path)
    assert after.st_ctime_ns != before.st_ctime_ns
    assert (after.st_mtime_ns, after.st_size, after.st_ino) == (before.st_mtime_ns, before.st_size, before.st_ino)

    elapse(app)
    assert "beta" in get_client_registry(app).clients


def test_invalid_client_spec_keeps_last_good(registry_app, caplog):
    """A file that parses but fails registry validation is treated like a bad file."""
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    bad = client_spec(default_resources=["urn:not:allowed"])
    write_registry(app.registry_path, {"alpha": bad}, bump_ns=10**9)
    elapse(app)
    with caplog.at_level(logging.INFO):
        assert get_client_registry(app) is original
    assert audit_events(caplog, "client_registry_reload_failed")


def test_missing_file_keeps_last_good(registry_app, caplog):
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    app.registry_path.unlink()
    elapse(app)
    with caplog.at_level(logging.INFO):
        assert get_client_registry(app) is original
    assert not audit_events(caplog, "client_registry_reload_failed")


def test_loader_missing_file(tmp_path):
    missing = str(tmp_path / "absent.json")
    assert load_client_registry(missing).clients == {}
    with pytest.raises(FileNotFoundError):
        load_client_registry(missing, missing_ok=False)


def test_file_vanishing_mid_reload_keeps_last_good(registry_app, caplog, monkeypatch):
    """The file changes, then disappears between the mtime check and the load.

    The loader's empty-registry fallback for a missing file must not replace every
    registered client with none.
    """
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    mtime, size, inode, ctime = app.config["_CLIENT_REGISTRY_STAMP"]
    changed = (mtime + 10**9, size, inode, ctime)
    monkeypatch.setattr(helpers_mod, "client_registry_stamp", lambda path: changed)
    app.registry_path.unlink()
    elapse(app)
    with caplog.at_level(logging.INFO):
        assert get_client_registry(app) is original
    [failed] = audit_events(caplog, "client_registry_reload_failed")
    assert failed["error_type"] == "FileNotFoundError"
    assert not audit_events(caplog, "client_registry_reloaded")

    # the file comes back with a new mtime and is picked up
    monkeypatch.undo()
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=2 * 10**9)
    elapse(app)
    assert "beta" in get_client_registry(app).clients


def test_reload_in_progress_does_not_block(registry_app):
    """While another thread holds the reload lock, a due check returns the current
    registry immediately instead of waiting, and the change is picked up later."""
    app = registry_app
    original = app.config["CLIENT_REGISTRY"]
    write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)
    elapse(app)

    assert helpers_mod._client_registry_reload_lock.acquire(blocking=False)
    try:
        assert get_client_registry(app) is original
    finally:
        helpers_mod._client_registry_reload_lock.release()

    assert "beta" in get_client_registry(app).clients


def _mint(client, client_id):
    basic = base64.b64encode(f"{client_id}:{SECRET}".encode()).decode()
    return client.post(
        "/token",
        data={"grant_type": GrantType.CLIENT_CREDENTIALS.value},
        headers={"Authorization": f"Basic {basic}"},
    )


def test_token_endpoint_sees_added_and_disabled_clients(registry_app):
    app = registry_app
    with app.test_client() as c:
        assert _mint(c, "alpha").status_code == 200
        assert _mint(c, "beta").status_code == 401

        write_registry(app.registry_path, {"alpha": client_spec(), "beta": client_spec()}, bump_ns=10**9)
        elapse(app)
        assert _mint(c, "beta").status_code == 200

        write_registry(
            app.registry_path,
            {"alpha": client_spec(), "beta": client_spec(enabled=False)},
            bump_ns=2 * 10**9,
        )
        elapse(app)
        assert _mint(c, "beta").status_code == 401
        assert _mint(c, "alpha").status_code == 200
