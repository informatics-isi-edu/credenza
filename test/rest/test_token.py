# Copyright 2025 University of Southern California
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import dataclasses
import logging
import time
import pytest
from flask import request
from werkzeug.exceptions import HTTPException

import credenza.rest.token as token_mod
from credenza.api.auth.client.adapters.adapter import (
    Subject,
    AdapterInterface,
    AdapterResult,
    AdapterAuthError,
    AdapterError,
)
from credenza.api.auth.client.client_registry import ClientRegistry, ClientRecord, AdapterConfig
from credenza.api.common.errors import OAuthError
from credenza.api.common.rate_limit import FixedWindowJitterLimiter
from credenza.api.session.storage.session_store import SessionType, ISSUED_TO_CLIENT


_UNSET = object()  # distinguishes "not passed" from an explicit None override


class DummyAdapter(AdapterInterface):
    ADAPTER_NAME = "dummy"
    SUPPORTED_AUTH_METHODS = ("client_secret_basic",)

    @classmethod
    def from_dict(cls, config, client_id):
        cfg = AdapterConfig(
            client_id=client_id,
            adapter_name=cls.ADAPTER_NAME,
            config_dict=config,
        )  # type: ignore[attr-defined]
        return cls(cfg)

    def authenticate(self, proof_context, allowed_methods=None):
        # default will be replaced via monkeypatch in tests
        raise NotImplementedError()


class StubAdapter:
    """Test-local adapter stub. Can be configured to return a result or raise an error."""

    ADAPTER_NAME = "stub"
    SUPPORTED_AUTH_METHODS = ("client_secret",)

    def __init__(self, result: AdapterResult = None, raise_exc: Exception = None):
        self._result = result
        self._raise = raise_exc
        # minimal AdapterConfig needed for client_rec.adapter_config
        self.config = AdapterConfig(
            client_id="stub-client", adapter_name=self.ADAPTER_NAME, config_dict={}
        )

    @classmethod
    def from_dict(cls, cfg, client_id):
        return cls()

    def authenticate(self, proof_context, allowed_methods=None):
        if self._raise:
            raise self._raise
        if self._result is None:
            raise AdapterError("no result configured")
        return self._result


def make_client_record(client_id: str, *,
                       enabled=True,
                       public=False,
                       allowed_grant_types=None,
                       allowed_resources=None,
                       allowed_scopes=None,
                       default_resources=None,
                       default_scopes=None,
                       adapter_instance=None,
                       additional_claims=None,
                       allowed_claims=None,
                       allowed_auth_methods=None,
                       allowed_redirect_uris=None,
                       allowed_token_exchange_targets=None,
                       absolute_session_lifetime_seconds=_UNSET):
    """Construct a ClientRecord suitable for tests (mirrors registry-loaded shape)."""

    # Default to allowing client_credentials unless test overrides it.
    if allowed_grant_types is None:
        allowed_grant_types = [token_mod.GrantType.CLIENT_CREDENTIALS.value]
    else:
        allowed_grant_types = list(allowed_grant_types)

    allowed_resources = allowed_resources or []
    allowed_scopes = allowed_scopes or []
    default_resources = default_resources or []
    default_scopes = default_scopes or []
    additional_claims = additional_claims or {}
    allowed_claims = allowed_claims or []
    allowed_auth_methods = allowed_auth_methods or []

    cr = ClientRecord(
        client_id=client_id,
        desc=None,
        enabled=enabled,
        public=public,
        adapter_config=(adapter_instance.config if adapter_instance is not None else None),
        adapter_class=(type(adapter_instance) if adapter_instance is not None else None),
        adapter_instance=adapter_instance,
        allowed_grant_types=list(allowed_grant_types),
        allowed_resources=list(allowed_resources),
        allowed_scopes=list(allowed_scopes),
        allowed_claims=list(allowed_claims),
        allowed_auth_methods=list(allowed_auth_methods),
        allowed_redirect_uris=list(allowed_redirect_uris or []),
        allowed_token_exchange_targets=list(allowed_token_exchange_targets or []),
        max_session_ttl_seconds=token_mod.DEFAULT_CLIENT_AUTH_MAX_SESSION_TTL,
        absolute_session_lifetime_seconds=(
            token_mod.DEFAULT_CLIENT_AUTH_MAX_SESSION_TTL
            if absolute_session_lifetime_seconds is _UNSET
            else absolute_session_lifetime_seconds
        ),
        default_resources=list(default_resources),
        default_scopes=list(default_scopes),
        additional_claims=additional_claims,
    )
    return cr


@pytest.fixture(autouse=True)
def register_blueprint(app):
    # ensure blueprint is registered for tests
    if "token" not in app.blueprints:
        app.register_blueprint(token_mod.token_blueprint)

    # Ensure a minimal CLIENT_REGISTRY and IDP_CLAIM_MAPS exist so tests do not KeyError.
    if "CLIENT_REGISTRY" not in app.config:
        app.config["CLIENT_REGISTRY"] = ClientRegistry(version="0", clients={})
    if "IDP_CLAIM_MAPS" not in app.config:
        app.config["IDP_CLAIM_MAPS"] = {}

    return app


def test_validate_client_missing_client_id(app):
    cr = ClientRegistry(version="0", clients={})
    with app.app_context():
        with app.test_request_context("/token", method="POST", data={}):
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_client(cr, proof_ctx)
            assert ei.value.code == 400


def test_validate_client_unknown_client(app):
    cr = ClientRegistry(version="0", clients={})
    with app.app_context():
        with app.test_request_context("/token", method="POST", data={"client_id": "nope"}):
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_client(cr, proof_ctx)
            assert ei.value.code == 401


def test_validate_grant_type_missing(app):
    client = make_client_record("c1", allowed_grant_types=[])
    with app.app_context():
        with app.test_request_context("/token", method="POST", data={"client_id": "c1"}):
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_grant_type(proof_ctx, client)
            assert ei.value.code == 400


def test_validate_grant_type_not_allowed(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={
                "client_id": "c1",
                "grant_type": "password"
            }
        ):
            client = make_client_record(
                "c1", allowed_grant_types=["some-other-grant"]
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_grant_type(proof_ctx, client)
            assert ei.value.code == 401


def test_validate_grant_type_success(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={
                "client_id": "c1",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value
            }
        ):
            client = make_client_record(
                "c1",
                allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            gt = token_mod.validate_grant_type(proof_ctx, client)
            assert gt == token_mod.GrantType.CLIENT_CREDENTIALS


def test_adapter_authenticate_missing_adapter(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={
                "client_id": "c1",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value
            }
        ):
            client = make_client_record(
                "c1",
                allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
                adapter_instance=None,
                public=False,
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.adapter_authenticate(proof_ctx, client)
            assert ei.value.code == 500


def test_adapter_authenticate_adapter_auth_error(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={
                "client_id": "c1",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value
            }
        ):
            subj = Subject(provider="client_secret", subject_id="c1")
            res = AdapterResult(subject=subj, additional_claims={"name": "svc"},
                                auth_context={"type": "client_secret"})
            exc = AdapterAuthError("not allowed", status=403,
                                   error_code=OAuthError.ACCESS_DENIED.value)
            adapter = StubAdapter(result=res, raise_exc=exc)
            client = make_client_record(
                "c1",
                allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
                adapter_instance=adapter,
                public=False,
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.adapter_authenticate(proof_ctx, client)
            assert ei.value.code == 403


def test_validate_resources_escalation(app):
    # requested resource not in allowed => 403
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={"client_id": "c1", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                  "resource": ["urn:svc:r2"]}
        ):
            subj = "urn:credenza:client:auth:client_secret:c1"
            adapter = StubAdapter()
            client = make_client_record(
                "c1", allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
                allowed_resources=["urn:svc:r1"], adapter_instance=adapter
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_resources_for_client(
                    proof_ctx=proof_ctx, client_rec=client, subject=subj
                )
            assert ei.value.code == 403


def test_validate_scopes_default_and_violation(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={"client_id": "c1", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value}
        ):
            adapter = StubAdapter()
            client = make_client_record(
                "c1",
                allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
                allowed_scopes=["s1", "s2"],
                default_scopes=["s1"],
                adapter_instance=adapter,
            )
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            requested = token_mod.validate_scopes_for_client(
                proof_ctx=proof_ctx, client_rec=client, subject="sub"
            )
            assert requested == ["s1"]

        # now request a scope not allowed
        with app.test_request_context(
            "/token", method="POST",
            data={
                "client_id": "c1",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                "scope": "s3",
            }
        ):
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_scopes_for_client(
                    proof_ctx=proof_ctx, client_rec=client, subject="sub"
                )
            assert ei.value.code == 403


def test_validate_and_clamp_ttl_behavior(app):
    with app.app_context():
        with app.test_request_context(
            "/token", method="POST",
            data={"client_id": "c1", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                  "requested_ttl_seconds": "3600"}
        ):
            adapter = StubAdapter()
            client = make_client_record(
                "c1", allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
                adapter_instance=adapter
            )
            # set client cap lower than requested by reconstructing dataclass
            client = client.__class__(**{**client.__dict__, "max_session_ttl_seconds": 1800})
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            ttl = token_mod.validate_and_clamp_ttl(
                proof_ctx=proof_ctx, client_rec=client, subject="sub"
            )
            assert ttl == 1800

        # invalid requested ttl should raise 400
        with app.test_request_context(
            "/token", method="POST",
            data={"client_id": "c1", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                  "requested_ttl_seconds": "notint"}
        ):
            proof_ctx = token_mod.ProofContext(request.form.to_dict(flat=False),
                                              dict(request.headers))
            with pytest.raises(HTTPException) as ei:
                token_mod.validate_and_clamp_ttl(
                    proof_ctx=proof_ctx, client_rec=client, subject="sub"
                )
            assert ei.value.code == 400


def test_client_credentials_happy_path_end_to_end(app):
    """
    Full flow for client_credentials:
      - client in registry (confidential)
      - adapter.authenticate returns an AdapterResult
      - token endpoint creates a session and returns access_token
    """
    subj = Subject(provider="client_secret", subject_id="svc-1")
    ar = AdapterResult(
        subject=subj,
        additional_claims={"email": "svc@example.com"},
        auth_context={"type": "client_secret"},
    )
    adapter = StubAdapter(result=ar, raise_exc=None)

    client = make_client_record(
        "svc-client",
        allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
        allowed_resources=["urn:svc:r1"],
        allowed_scopes=["s1"],
        default_resources=["urn:svc:r1"],
        default_scopes=["s1"],
        adapter_instance=adapter,
    )

    registry = ClientRegistry(version="1", clients={"svc-client": client})

    # push registry into app config
    app.config["CLIENT_REGISTRY"] = registry
    app.config["IDP_CLAIM_MAPS"] = {}

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={
                "client_id": "svc-client",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
            },
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert "access_token" in body and "expires_in" in body

        # session should be created in store
        store = app.config["SESSION_STORE"]
        sessions = store.list_session_ids()
        assert len(sessions) >= 1

        assert body["token_type"] == "bearer"
        assert isinstance(body["expires_in"], int)


def test_client_credentials_absolute_lifetime_clamped_to_ceiling(app):
    """
    A client configuring an absolute_session_lifetime_seconds larger than the
    server-wide MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS ceiling gets clamped down to
    the ceiling, not the larger client-configured value.
    """
    subj = Subject(provider="client_secret", subject_id="svc-ceiling")
    ar = AdapterResult(subject=subj, additional_claims={}, auth_context={})
    adapter = StubAdapter(result=ar, raise_exc=None)

    client = make_client_record(
        "svc-ceiling-client",
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
        adapter_instance=adapter,
        absolute_session_lifetime_seconds=31536000,  # 1 year, exceeds the default ceiling
    )
    registry = ClientRegistry(version="1", clients={"svc-ceiling-client": client})

    app.config["CLIENT_REGISTRY"] = registry
    app.config["IDP_CLAIM_MAPS"] = {}
    # exercise the default ceiling explicitly rather than relying on app.py's env default
    app.config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] = token_mod.MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS

    before = int(time.time())
    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={
                "client_id": "svc-ceiling-client",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
            },
        )
        assert resp.status_code == 200

        # SessionStore()'s default backend arg is shared across tests (a mutable
        # default argument), so filter by sub rather than assuming index 0.
        store = app.config["SESSION_STORE"]
        session = next(
            s for sid in store.list_session_ids()
            if (s := store.get_session_data(sid)) and s.userinfo.get("sub") == subj.to_sub()
        )
        # absolute_expires_at must reflect the ceiling (86400s), not the client's
        # requested 31536000s.
        assert session.absolute_expires_at <= before + token_mod.MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS + 5
        assert session.absolute_expires_at < before + 31536000


def test_client_credentials_absolute_lifetime_unset_uses_ceiling_default(app):
    """
    A client with no absolute_session_lifetime_seconds configured (None, as happens
    when the field is omitted from client_registry.json) falls back to the ceiling
    itself, preserving today's default behavior.
    """
    subj = Subject(provider="client_secret", subject_id="svc-unset")
    ar = AdapterResult(subject=subj, additional_claims={}, auth_context={})
    adapter = StubAdapter(result=ar, raise_exc=None)

    client = make_client_record(
        "svc-unset-client",
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
        adapter_instance=adapter,
        absolute_session_lifetime_seconds=None,
    )
    registry = ClientRegistry(version="1", clients={"svc-unset-client": client})

    app.config["CLIENT_REGISTRY"] = registry
    app.config["IDP_CLAIM_MAPS"] = {}
    app.config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] = token_mod.MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS

    before = int(time.time())
    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={
                "client_id": "svc-unset-client",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
            },
        )
        assert resp.status_code == 200

        store = app.config["SESSION_STORE"]
        session = next(
            s for sid in store.list_session_ids()
            if (s := store.get_session_data(sid)) and s.userinfo.get("sub") == subj.to_sub()
        )
        assert before + token_mod.MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS <= session.absolute_expires_at <= \
               before + token_mod.MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS + 5


def test_client_credentials_long_absolute_lifetime_triggers_audit_event(caplog, app):
    """
    A client whose (post-ceiling-clamp) absolute lifetime exceeds
    LONG_ABSOLUTE_LIFETIME_AUDIT_THRESHOLD_SECONDS gets a non-blocking
    token_issued_long_absolute_lifetime audit event -- issuance still succeeds.
    """
    subj = Subject(provider="client_secret", subject_id="svc-long-lived")
    ar = AdapterResult(subject=subj, additional_claims={}, auth_context={})
    adapter = StubAdapter(result=ar, raise_exc=None)

    client = make_client_record(
        "svc-long-lived-client",
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
        adapter_instance=adapter,
        absolute_session_lifetime_seconds=31536000,  # 1 year, well past the 14-day threshold
    )
    registry = ClientRegistry(version="1", clients={"svc-long-lived-client": client})

    app.config["CLIENT_REGISTRY"] = registry
    app.config["IDP_CLAIM_MAPS"] = {}
    # raise the ceiling too, so the configured value isn't clamped below the threshold
    app.config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] = 31536000

    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post(
                "/token",
                data={
                    "client_id": "svc-long-lived-client",
                    "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                },
            )
            assert resp.status_code == 200

    events = [r.msg["event"] for r in caplog.records if isinstance(r.msg, dict) and "event" in r.msg]
    assert "token_issued_long_absolute_lifetime" in events
    assert "token_issued" in events  # issuance itself is unaffected
    [issued] = _audit_records(caplog, "token_issued")
    assert issued["session_id"] in app.config["SESSION_STORE"].list_session_ids()
    assert "session" not in issued


def test_client_credentials_normal_lifetime_no_long_lifetime_audit_event(caplog, app):
    """A client with a normal (default, ~30-minute) absolute lifetime does not
    trigger the long-lifetime audit event."""
    subj = Subject(provider="client_secret", subject_id="svc-normal")
    ar = AdapterResult(subject=subj, additional_claims={}, auth_context={})
    adapter = StubAdapter(result=ar, raise_exc=None)

    client = make_client_record(
        "svc-normal-client",
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
        adapter_instance=adapter,
    )
    registry = ClientRegistry(version="1", clients={"svc-normal-client": client})

    app.config["CLIENT_REGISTRY"] = registry
    app.config["IDP_CLAIM_MAPS"] = {}

    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post(
                "/token",
                data={
                    "client_id": "svc-normal-client",
                    "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                },
            )
            assert resp.status_code == 200

    events = [r.msg["event"] for r in caplog.records if isinstance(r.msg, dict) and "event" in r.msg]
    assert "token_issued_long_absolute_lifetime" not in events
    assert "token_issued" in events


def _issue_with_lifetimes(app, caplog, client_id, *, idle, absolute, ceiling=None):
    """Issue a client_credentials token for a client with the given lifetimes; return
    (response JSON, session, token_issued audit record)."""
    subj = Subject(provider="client_secret", subject_id=client_id)
    adapter = StubAdapter(result=AdapterResult(subject=subj, additional_claims={}, auth_context={}))
    client = make_client_record(client_id, allowed_resources=["urn:svc:r1"], default_resources=["urn:svc:r1"],
                                adapter_instance=adapter, absolute_session_lifetime_seconds=absolute)
    client = dataclasses.replace(client, max_session_ttl_seconds=idle)
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={client_id: client})
    app.config["IDP_CLAIM_MAPS"] = {}
    if ceiling is not None:
        app.config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] = ceiling
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={"client_id": client_id,
                                          "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
    assert resp.status_code == 200
    body = resp.get_json()
    _, session = app.config["SESSION_STORE"].get_active_session_by_session_key(body["access_token"])
    [issued] = _audit_records(caplog, "token_issued")
    return body, session, issued


@pytest.mark.parametrize("idle, absolute, ceiling, expected", [
    (88200, 88200, 86400, 86400),   # idle TTL above the server ceiling
    (1800, 600, None, 600),         # registry entry with absolute lifetime below the idle TTL
])
def test_client_credentials_idle_ttl_clamped_to_absolute_lifetime(caplog, app, idle, absolute, ceiling, expected):
    """expires_in never overstates a token's life: the idle TTL is clamped to the
    (ceiling-clamped) absolute lifetime, and the clamp is recorded in token_issued."""
    before = int(time.time())
    body, session, issued = _issue_with_lifetimes(app, caplog, "svc-clamp", idle=idle, absolute=absolute,
                                                  ceiling=ceiling)
    assert body["expires_in"] == expected
    assert session is not None and session.expires_at <= int(time.time()) + expected
    assert session.expires_at >= before + expected
    assert issued["ttl"] == expected and issued["absolute_ttl"] == expected
    assert issued["ttl_clamped_to_absolute"] is True


def test_client_credentials_idle_ttl_within_absolute_not_flagged(caplog, app):
    body, _, issued = _issue_with_lifetimes(app, caplog, "svc-noclamp", idle=1800, absolute=86400)
    assert body["expires_in"] == 1800
    assert "ttl_clamped_to_absolute" not in issued


def test_adapter_autherror_propagates(monkeypatch, app):
    # Arrange: client_rec whose adapter.authenticate raises AdapterAuthError (403)
    def fake_auth(*a, **k):
        raise AdapterAuthError("not allowed", status=403, error_code="unauthorized_client")

    adapter = DummyAdapter.from_dict({}, "svc-adp")
    monkeypatch.setattr(adapter, "authenticate", fake_auth)

    cr = make_client_record(
        client_id="bad-adapter",
        adapter_instance=adapter,
        allowed_auth_methods=["client_secret_basic"],
    )
    # monkeypatch the registry lookup
    class FakeRegistry:
        def get(self, cid):
            return cr if cid == "bad-adapter" else None

    monkeypatch.setitem(app.config, "CLIENT_REGISTRY", FakeRegistry())

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={
                "client_id": "bad-adapter",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
            },
        )
        assert resp.status_code == 403
        j = resp.get_json()
        assert j["error"]


def test_adapter_error_results_500(monkeypatch, app):
    def fake_auth(*a, **k):
        raise AdapterError("internal adapter failure")

    adapter = DummyAdapter.from_dict({}, "svc-adp2")
    monkeypatch.setattr(adapter, "authenticate", fake_auth)
    cr = make_client_record(client_id="bad-adapter-2", adapter_instance=adapter)

    class FakeRegistry:
        def get(self, cid):
            return cr if cid == "bad-adapter-2" else None

    monkeypatch.setitem(app.config, "CLIENT_REGISTRY", FakeRegistry())

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={
                "client_id": "bad-adapter-2",
                "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
            },
        )
        assert resp.status_code == 500


def test_validate_client_missing_and_unknown(monkeypatch, app):
    # missing client_id -> 400
    with app.test_client() as c:
        resp = c.post("/token", data={"grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
        assert resp.status_code == 400

    # unknown client -> 401
    class EmptyRegistry:
        def get(self, cid):
            return None

    monkeypatch.setitem(app.config, "CLIENT_REGISTRY", EmptyRegistry())
    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={"client_id": "nope", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value},
        )
        assert resp.status_code == 401


def test_validate_grant_type_missing_and_unsupported(monkeypatch, app):
    adapter = DummyAdapter.from_dict({}, "c1")
    cr = make_client_record(
        client_id="c1",
        adapter_instance=adapter,
        allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
    )
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr})())

    with app.test_client() as c:
        # missing grant_type -> 400
        resp = c.post("/token", data={"client_id": "c1"})
        assert resp.status_code == 400

        # unsupported grant_type (bad string) -> 400
        resp2 = c.post("/token", data={"client_id": "c1", "grant_type": "bad_grant"})
        assert resp2.status_code == 400

        # not allowed grant_type -> 401 (make a client that doesn't allow that)
        cr2 = make_client_record(client_id="c2", adapter_instance=adapter, allowed_grant_types=["something_else"])
        monkeypatch.setitem(app.config,
                            "CLIENT_REGISTRY", type("R2", (object,), {"get": lambda self, cid: cr2})())
        resp3 = c.post(
            "/token",
            data={"client_id": "c2", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value},
        )
        assert resp3.status_code == 401


def test_public_client_not_implemented(monkeypatch, app):
    adapter = DummyAdapter.from_dict({}, "pub")
    cr = make_client_record(
        client_id="pubid",
        adapter_instance=adapter,
        public=True,
        allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
    )
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr})())

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={"client_id": "pubid", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value},
        )
        # NotImplementedError currently raised -> flask returns 500
        assert resp.status_code == 500


def test_validate_resources_escalation_and_default_and_excessive(monkeypatch, app):
    # Setup adapter result success
    subject = Subject(provider="dummy", subject_id="svcsub")

    def good_auth(*a, **k):
        return AdapterResult(subject=subject, additional_claims={}, auth_context={})

    adapter = DummyAdapter.from_dict({}, "ok")
    monkeypatch.setattr(adapter, "authenticate", good_auth)

    # Case: no allowed_resources -> server error
    cr_no_allowed = make_client_record(client_id="r1", adapter_instance=adapter, allowed_resources=[])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr_no_allowed})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "r1",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
        assert resp.status_code == 500

    # Case: resource escalation attempt - client allowed only A but requests B
    cr_allowed = make_client_record(client_id="r2",
                                    adapter_instance=adapter,
                                    allowed_resources=["urn:svc:A"],
                                    default_resources=[])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R2", (object,), {"get": lambda self, cid: cr_allowed})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "r2",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "resource": "urn:svc:B"})
        assert resp.status_code == 403

    # Case: defaulted resources used when none requested
    cr_default = make_client_record(client_id="r3",
                                    adapter_instance=adapter,
                                    allowed_resources=["urn:svc:A"],
                                    default_resources=["urn:svc:A"])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R3", (object,), {"get": lambda self, cid: cr_default})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "r3",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
        assert resp.status_code == 200

    # Case: excessive resources (>MAX_RESOURCES) -> 400
    many = [f"urn:res:res{i}" for i in range(token_mod.MAX_RESOURCES + 1)]
    cr_many = make_client_record(client_id="r4",
                                 adapter_instance=adapter,
                                 allowed_resources=many,
                                 default_resources=many)
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R4", (object,), {"get": lambda self, cid: cr_many})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "r4", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
        assert resp.status_code == 400


def test_client_credentials_resource_missing_no_default_403(monkeypatch, app):
    """
    No resource param in request and no default_resources on the client -> 403.
    Exercises the token_request_resource_missing audit event path.
    """
    subject = Subject(provider="dummy", subject_id="svcsub")
    adapter = DummyAdapter.from_dict({}, "ok-res-miss")
    monkeypatch.setattr(
        adapter,
        "authenticate",
        lambda *a, **k: AdapterResult(subject=subject, additional_claims={}, auth_context={}),
    )

    cr = make_client_record(
        client_id="res-miss",
        adapter_instance=adapter,
        allowed_resources=["urn:svc:r1"],
        default_resources=[],   # no default
    )
    monkeypatch.setitem(
        app.config,
        "CLIENT_REGISTRY",
        type("R", (object,), {"get": lambda self, cid: cr})(),
    )

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={"client_id": "res-miss",
                  "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value},
            # deliberately no 'resource' param
        )
    assert resp.status_code == 403


def test_client_credentials_scope_excessive_400(monkeypatch, app):
    """
    Requesting more than MAX_SCOPES distinct scopes -> 400.
    Exercises the token_request_scope_excessive audit event path.
    """
    subject = Subject(provider="dummy", subject_id="svcsub")
    adapter = DummyAdapter.from_dict({}, "ok-scope-excess")
    monkeypatch.setattr(
        adapter,
        "authenticate",
        lambda *a, **k: AdapterResult(subject=subject, additional_claims={}, auth_context={}),
    )

    many_scopes = [f"scope{i}" for i in range(token_mod.MAX_SCOPES + 1)]
    cr = make_client_record(
        client_id="scope-excess",
        adapter_instance=adapter,
        allowed_scopes=many_scopes,
        default_scopes=many_scopes,
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
    )
    monkeypatch.setitem(
        app.config,
        "CLIENT_REGISTRY",
        type("R", (object,), {"get": lambda self, cid: cr})(),
    )

    with app.test_client() as c:
        resp = c.post(
            "/token",
            data={"client_id": "scope-excess",
                  "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                  "scope": " ".join(many_scopes)},
        )
    assert resp.status_code == 400


def test_validate_scopes_missing_default_and_violation(monkeypatch, app):
    subject = Subject(provider="dummy", subject_id="svcsub")
    adapter = DummyAdapter.from_dict({}, "ok2")
    monkeypatch.setattr(adapter,
                        "authenticate",
                        lambda *a, **k: AdapterResult(subject=subject, additional_claims={}, auth_context={}))

    # missing scopes + no default -> 400
    cr_noscope = make_client_record(client_id="s1", adapter_instance=adapter,
                                    allowed_scopes=["a"], allowed_resources=["urn:svc:r1"])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr_noscope})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "s1",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "resource": "urn:svc:r1"})
        assert resp.status_code == 400

    # scope violation -> 403
    cr_allowed = make_client_record(client_id="s2", adapter_instance=adapter,
                                    allowed_scopes=["x"], default_scopes=["x"],
                                    allowed_resources=["urn:svc:r1"])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R2", (object,), {"get": lambda self, cid: cr_allowed})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "s2",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "scope": "y",
                                      "resource": "urn:svc:r1"})
        assert resp.status_code == 403

    # defaulted scope -> 200
    cr_def = make_client_record(client_id="s3", adapter_instance=adapter,
                                allowed_scopes=["x"], default_scopes=["x"],
                                allowed_resources=["urn:svc:r1"])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R3", (object,), {"get": lambda self, cid: cr_def})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "s3",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "resource": "urn:svc:r1"})
        assert resp.status_code == 200


def test_validate_and_clamp_ttl_bad_and_clamp(monkeypatch, app):
    subject = Subject(provider="dummy", subject_id="svcsub")
    adapter = DummyAdapter.from_dict({}, "ok3")
    monkeypatch.setattr(adapter, "authenticate",
                        lambda *a, **k: AdapterResult(subject=subject, additional_claims={}, auth_context={}))

    # invalid TTL must return 400
    cr = make_client_record(client_id="t1", adapter_instance=adapter,
                            allowed_resources=["urn:svc:r1"])

    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "t1",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "requested_ttl_seconds": "notint",
                                      "resource": "urn:svc:r1"})
        assert resp.status_code == 400

    # clamp TTL: request bigger than client_rec.max_session_ttl_seconds -> should be clamped and return 200
    cr2 = make_client_record(client_id="t2", adapter_instance=adapter,
                             allowed_resources=["urn:svc:r1"])
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R2", (object,), {"get": lambda self, cid: cr2})())
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "t2",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value,
                                      "requested_ttl_seconds": "99999",
                                      "resource": "urn:svc:r1"})
        assert resp.status_code in (200, 400, 401)


def test_merge_userinfo_merges_adapter_and_client_claims(monkeypatch, app):
    subject = Subject(provider="dummy", subject_id="svcmerge")
    adapter = DummyAdapter.from_dict({}, "ok4")
    monkeypatch.setattr(adapter,
                        "authenticate",
                        lambda *a, **k: AdapterResult(subject=subject,
                                                      additional_claims={"role": "svc"},
                                                      auth_context={}))

    cr = make_client_record(
        client_id="m1",
        adapter_instance=adapter,
        additional_claims={"env": "test"},
        allowed_claims=["env", "role"],
    )
    monkeypatch.setitem(app.config,
                        "CLIENT_REGISTRY", type("R", (object,), {"get": lambda self, cid: cr})())

    # call the internal merge_userinfo helper inside app context
    with app.app_context():
        merged = token_mod.merge_userinfo({"sub": "x"}, cr, adapter_claims={"role": "svc"})
    assert "env" in merged and "role" in merged


# ===========================================================================
# authorization_code grant handler tests
# ===========================================================================

import hashlib
import base64
from credenza.api.session.storage.session_store import SessionType


_REDIRECT_URI_TC = "https://client.example/callback"
_RESOURCE_TC = "https://api.example/"
_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"  # 43-char RFC 7636 example


def _audit_records(caplog, event):
    """Audit records of the given event type captured by caplog."""
    return [r.msg for r in caplog.records if isinstance(r.msg, dict) and r.msg.get("event") == event]


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _make_authz_client(app, public=True, allowed_resources=None):
    """Register a client_rec that allows authorization_code grant."""
    cr = make_client_record(
        client_id="authz-client",
        public=public,
        allowed_grant_types=["authorization_code"],
        allowed_resources=allowed_resources or [_RESOURCE_TC],
        allowed_redirect_uris=[_REDIRECT_URI_TC],
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={"authz-client": cr}
    )
    return cr


def _store_code(store, *, client_id="authz-client", redirect_uri=_REDIRECT_URI_TC,
                session_id, code_challenge=None, code_challenge_method=None,
                resources=None, realm="test"):
    """Store an authorization code payload and return (code, payload)."""
    import secrets as _sec
    code = _sec.token_urlsafe(32)
    payload = {
        "session_id":            session_id,
        "client_id":             client_id,
        "redirect_uri":          redirect_uri,
        "code_challenge":        code_challenge,
        "code_challenge_method": code_challenge_method,
        "scope":                 "openid email",
        "resources":             resources or [_RESOURCE_TC],
        "realm":                 realm,
        "issued_at":             int(time.time()),
    }
    store.set_authorization_code(code, payload, ttl=300)
    return code, payload


def _create_user_session(store):
    """Create a live USER session and return (sid, skey)."""
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid,
        session_type=SessionType.USER,
        access_token=store.generate_session_key(),
        userinfo={"sub": "u1", "email": "u@example.com"},
        realm="test",
        allowed_resources=[_RESOURCE_TC],
    )
    return sid, skey


def test_authz_code_happy_path_with_pkce(app, store, monkeypatch):
    """Valid code + PKCE -- 200 with access_token."""
    _make_authz_client(app)
    sid, expected_skey = _create_user_session(store)
    challenge = _s256(_VERIFIER)
    code, _ = _store_code(store, session_id=sid,
                          code_challenge=challenge, code_challenge_method="S256")

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":     "authz-client",
            "grant_type":    "authorization_code",
            "code":          code,
            "redirect_uri":  _REDIRECT_URI_TC,
            "code_verifier": _VERIFIER,
        })
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["access_token"] == expected_skey
    assert data["token_type"].lower() == "bearer"
    assert "expires_in" in data


def test_authz_code_happy_path_no_pkce_confidential(app, store, monkeypatch):
    """Confidential client without PKCE -- 200."""
    _make_authz_client(app, public=False)
    sid, expected_skey = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid)

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert resp.status_code == 200
    assert resp.get_json()["access_token"] == expected_skey


def test_authz_code_missing_code(app, store):
    _make_authz_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert resp.status_code == 400


def test_authz_code_missing_redirect_uri(app, store):
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":  "authz-client",
            "grant_type": "authorization_code",
            "code":       code,
        })
    assert resp.status_code == 400


def test_authz_code_invalid_code(app, store):
    """Non-existent code -- 400 INVALID_GRANT."""
    _make_authz_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         "no-such-code",
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert resp.status_code == 400


def test_authz_code_single_use(app, store):
    """Auth code can only be used once."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid)

    with app.test_client() as c:
        r1 = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": _REDIRECT_URI_TC,
        })
        r2 = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert r1.status_code == 200
    assert r2.status_code == 400


def test_authz_code_client_mismatch(caplog, app, store):
    """Code issued to different client -- 400, audited against the code's session."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid, client_id="other-client")
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":    "authz-client",
                "grant_type":   "authorization_code",
                "code":         code,
                "redirect_uri": _REDIRECT_URI_TC,
            })
    assert resp.status_code == 400
    [record] = _audit_records(caplog, "token_authz_code_client_mismatch")
    assert record["session_id"] == sid


def test_authz_code_redirect_uri_mismatch(app, store):
    """redirect_uri in request doesn't match stored payload -- 400."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": "https://evil.example/callback",
        })
    assert resp.status_code == 400


def test_authz_code_pkce_wrong_verifier(caplog, app, store):
    """Wrong code_verifier -- 400 INVALID_GRANT, audited against the code's session."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    challenge = _s256(_VERIFIER)
    code, _ = _store_code(store, session_id=sid,
                          code_challenge=challenge, code_challenge_method="S256")
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":     "authz-client",
                "grant_type":    "authorization_code",
                "code":          code,
                "redirect_uri":  _REDIRECT_URI_TC,
                "code_verifier": "wrong-verifier-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            })
    assert resp.status_code == 400
    [record] = _audit_records(caplog, "token_authz_code_pkce_failed")
    assert record["session_id"] == sid


def test_authz_code_pkce_missing_verifier(app, store):
    """Challenge stored but no verifier provided -- 400."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    challenge = _s256(_VERIFIER)
    code, _ = _store_code(store, session_id=sid,
                          code_challenge=challenge, code_challenge_method="S256")
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert resp.status_code == 400


def test_authz_code_session_expired(app, store):
    """Session was deleted before code exchange -- 400 INVALID_GRANT."""
    _make_authz_client(app)
    sid, _ = _create_user_session(store)
    code, _ = _store_code(store, session_id=sid)
    store.delete_session(sid)  # simulate session expiry
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":    "authz-client",
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": _REDIRECT_URI_TC,
        })
    assert resp.status_code == 400


# ===========================================================================
# token_exchange grant handler tests
# ===========================================================================

_TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
_TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"


def _make_exchange_client(app, *,
                          allowed_resources=None,
                          allowed_scopes=None,
                          allowed_targets=None,
                          max_session_ttl_seconds=None):
    """Register a client that allows token_exchange grant."""
    cr = make_client_record(
        client_id="exchange-client",
        public=True,  # no adapter auth required for these tests
        allowed_grant_types=[_TOKEN_EXCHANGE_GRANT],
        allowed_resources=allowed_resources or [_RESOURCE_TC],
        allowed_scopes=allowed_scopes or [],
        allowed_token_exchange_targets=allowed_targets or [_RESOURCE_TC],
    )
    if max_session_ttl_seconds is not None:
        from dataclasses import replace
        cr = replace(cr, max_session_ttl_seconds=max_session_ttl_seconds)
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={"exchange-client": cr}
    )
    return cr


def _create_subject_session(store, scopes="openid email", resources=None):
    """Create a live USER session suitable for use as token-exchange subject."""
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid,
        session_type=SessionType.USER,
        access_token=store.generate_session_key(),
        userinfo={"sub": "u1", "email": "u@example.com"},
        realm="test",
        scopes=scopes,
        allowed_resources=resources or [_RESOURCE_TC],
    )
    return sid, skey


def test_token_exchange_happy_path(app, store):
    """Valid exchange returns DERIVED token with RFC 8693 fields."""
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           _RESOURCE_TC,
        })
    assert resp.status_code == 200
    data = resp.get_json()
    assert "access_token" in data
    assert data["token_type"].lower() == "bearer"
    assert data["issued_token_type"] == _TOKEN_TYPE_ACCESS
    assert "expires_in" in data
    assert data["expires_in"] <= token_mod.DERIVED_SESSION_MAX_TTL


def test_token_exchange_derives_session_type(app, store):
    """Issued session has SessionType.DERIVED."""
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 200
    derived_skey = resp.get_json()["access_token"]
    _, derived_session = store.get_active_session_by_session_key(derived_skey)
    assert derived_session is not None
    assert derived_session.is_derived()


def test_token_exchange_missing_subject_token(app, store):
    _make_exchange_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 400


def test_token_exchange_missing_subject_token_type(app, store):
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":     "exchange-client",
            "grant_type":    _TOKEN_EXCHANGE_GRANT,
            "subject_token": skey,
        })
    assert resp.status_code == 400


def test_token_exchange_unsupported_subject_token_type(app, store):
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        })
    assert resp.status_code == 400


def test_token_exchange_invalid_subject_token(app, store):
    """Non-existent/expired subject token -- 400 INVALID_TOKEN."""
    _make_exchange_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      "no-such-token",
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 400


def test_token_exchange_transitive_denied(caplog, app, store):
    """DERIVED sessions cannot be used as subject tokens; the denial names the presented session."""
    _make_exchange_client(app)
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid,
        session_type=SessionType.DERIVED,
        access_token=store.generate_session_key(),
        userinfo={"sub": "u1"},
        realm="test",
        scopes="openid",
        allowed_resources=[_RESOURCE_TC],
    )
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":          "exchange-client",
                "grant_type":         _TOKEN_EXCHANGE_GRANT,
                "subject_token":      skey,
                "subject_token_type": _TOKEN_TYPE_ACCESS,
            })
    assert resp.status_code == 403
    [record] = _audit_records(caplog, "token_exchange_transitive_denied")
    assert record["session_id"] == sid
    assert "sid" not in record


def test_token_exchange_default_deny_no_targets(app, store):
    """Client with empty allowed_token_exchange_targets -- 403."""
    cr = make_client_record(
        client_id="exchange-client",
        public=True,
        allowed_grant_types=[_TOKEN_EXCHANGE_GRANT],
        allowed_resources=[_RESOURCE_TC],
        allowed_token_exchange_targets=[],
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={"exchange-client": cr}
    )
    _, skey = _create_subject_session(store)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 403


def test_token_exchange_resource_not_in_targets(app, store):
    """Requested resource not in allowed_token_exchange_targets -- 403."""
    _make_exchange_client(app, allowed_targets=["https://other.example/"])
    _, skey = _create_subject_session(store, resources=[_RESOURCE_TC])
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           _RESOURCE_TC,
        })
    assert resp.status_code == 403


def test_token_exchange_resource_not_in_subject_session_succeeds(app, store):
    """Exchange to a resource not in the subject session's bound resources succeeds
    when the client has explicit allowed_token_exchange_targets permission.

    The subject token's resource binding establishes identity (who the user is),
    not the ceiling of downstream delegation. allowed_token_exchange_targets is
    the policy boundary for what the exchange client can access on the user's
    behalf. This supports the MCP delegation pattern where the user's token is
    scoped to the MCP resource server but the MCP server needs to exchange it
    for access to downstream DERIVA services. See ADR-0001 and ADR-0002.
    """
    other = "https://other.example/"
    _make_exchange_client(
        app,
        allowed_resources=[_RESOURCE_TC, other],
        allowed_targets=[_RESOURCE_TC, other],
    )
    _, skey = _create_subject_session(store, resources=[_RESOURCE_TC])
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           other,
        })
    assert resp.status_code == 200


def test_token_exchange_cross_resource_delegation_denied_without_target(app, store):
    """Exchange to a resource outside allowed_token_exchange_targets is still denied
    even if the client has it in allowed_resources."""
    other = "https://other.example/"
    _make_exchange_client(
        app,
        allowed_resources=[_RESOURCE_TC, other],
        allowed_targets=[_RESOURCE_TC],  # other is NOT in targets
    )
    _, skey = _create_subject_session(store, resources=[_RESOURCE_TC])
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           other,
        })
    assert resp.status_code == 403


def test_token_exchange_scope_escalation_beyond_subject(caplog, app, store):
    """Requesting a scope not held by the subject -- 403; the denial names the presented session."""
    _make_exchange_client(app, allowed_scopes=["openid", "email", "admin"])
    sid, skey = _create_subject_session(store, scopes="openid email")
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":          "exchange-client",
                "grant_type":         _TOKEN_EXCHANGE_GRANT,
                "subject_token":      skey,
                "subject_token_type": _TOKEN_TYPE_ACCESS,
                "scope":              "openid email admin",
            })
    assert resp.status_code == 403
    [record] = _audit_records(caplog, "token_exchange_scope_escalation")
    assert record["session_id"] == sid


def test_token_exchange_scope_beyond_client_allowed(app, store):
    """Subject has scope but client's allowed_scopes don't include it -- 403."""
    _make_exchange_client(app, allowed_scopes=["openid"])
    _, skey = _create_subject_session(store, scopes="openid email")
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "scope":              "openid email",
        })
    assert resp.status_code == 403


def test_token_exchange_confidential_client_auth_failure(app, store):
    """Confidential exchange client with bad credentials -- 401, no derived session created."""
    adapter = DummyAdapter.from_dict({}, "conf-exchange")
    cr = make_client_record(
        client_id="conf-exchange",
        public=False,
        allowed_grant_types=[_TOKEN_EXCHANGE_GRANT],
        allowed_resources=[_RESOURCE_TC],
        allowed_token_exchange_targets=[_RESOURCE_TC],
        adapter_instance=adapter,
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={"conf-exchange": cr}
    )
    _, skey = _create_subject_session(store)

    import unittest.mock as _mock
    with _mock.patch.object(
        adapter, "authenticate",
        side_effect=AdapterAuthError("bad secret", status=401,
                                    error_code=OAuthError.UNAUTHORIZED_CLIENT.value),
    ):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":          "conf-exchange",
                "grant_type":         _TOKEN_EXCHANGE_GRANT,
                "subject_token":      skey,
                "subject_token_type": _TOKEN_TYPE_ACCESS,
            })
    assert resp.status_code == 401


def test_token_exchange_ttl_capped(app, store):
    """Derived session TTL is capped at DERIVED_SESSION_MAX_TTL."""
    _make_exchange_client(app, max_session_ttl_seconds=9999)
    _, skey = _create_subject_session(store)

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 200
    assert resp.get_json()["expires_in"] <= token_mod.DERIVED_SESSION_MAX_TTL


# ===========================================================================
# RFC 7009 token revocation tests
# ===========================================================================

def _make_revoke_client(app, client_id="revoke-client"):
    """Register a minimal client that can call /revoke."""
    cr = make_client_record(
        client_id=client_id,
        public=True,
        allowed_grant_types=["authorization_code"],
        allowed_resources=[_RESOURCE_TC],
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={client_id: cr}
    )
    return cr


def test_revoke_happy_path_user_session(app, store):
    """Revoking a live user session returns 200 and removes it from the store."""
    _make_revoke_client(app)
    sid, skey = _create_user_session(store)

    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "revoke-client", "token": skey})
    assert resp.status_code == 200
    # Session should be gone
    assert store.get_session_by_session_key(skey) == (None, None)


def _register(app, *records):
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={r.client_id: r for r in records})


def _revoker(client_id):
    """A public client that may call /revoke (public clients revoke with client_id alone)."""
    return make_client_record(client_id=client_id, public=True, allowed_grant_types=["authorization_code"],
                              allowed_resources=[_RESOURCE_TC])


def _service_session_issued_to(store, client_id):
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid, session_type=SessionType.SERVICE, access_token=store.generate_session_key(),
        userinfo={"sub": "svc1"}, realm="test", metadata={ISSUED_TO_CLIENT: client_id},
    )
    return sid, skey


def test_revoke_by_issuing_client(app, store):
    _register(app, _revoker("owner"))
    _, skey = _service_session_issued_to(store, "owner")
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "owner", "token": skey})
    assert resp.status_code == 200
    assert store.get_session_by_session_key(skey) == (None, None)


def test_revoke_by_another_client_refused(app, store, caplog):
    """RFC 7009 sec. 2.1: a token issued to one client cannot be revoked by another."""
    _register(app, _revoker("owner"), _revoker("other"))
    sid, skey = _service_session_issued_to(store, "owner")
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/revoke", data={"client_id": "other", "token": skey})
    assert resp.status_code == 401
    assert store.get_session_by_session_key(skey)[0] == sid  # still live
    [mismatch] = _audit_records(caplog, "revoke_token_client_mismatch")
    assert mismatch["client_id"] == "other" and mismatch["issued_to_client_id"] == "owner"
    assert not _audit_records(caplog, "token_revoked")


def test_revoke_older_service_session_checked_through_auth_context(app, store):
    """A client_credentials session from before ISSUED_TO_CLIENT was recorded still names
    its client in auth_context, so it gets the ownership check too."""
    _register(app, _revoker("owner"), _revoker("other"))
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid, session_type=SessionType.SERVICE, access_token=store.generate_session_key(),
        userinfo={"sub": "svc1"}, realm="test",
        metadata={"auth_context": {"name": "client_secret", "client_id": "owner"}},
    )
    with app.test_client() as c:
        assert c.post("/revoke", data={"client_id": "other", "token": skey}).status_code == 401
        assert c.post("/revoke", data={"client_id": "owner", "token": skey}).status_code == 200


def test_revoke_session_without_recorded_client_by_any_client(app, store):
    """Browser logins, and sessions created before the issuing client was recorded,
    stay revocable by any registered client presenting them."""
    _register(app, _revoker("anyone"))
    _, skey = _create_user_session(store)
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "anyone", "token": skey})
    assert resp.status_code == 200
    assert store.get_session_by_session_key(skey) == (None, None)


def test_revoke_unregistered_client_refused(app, store):
    app.config["ALLOW_UNREGISTERED_CLIENTS"] = True
    _register(app)
    _, skey = _service_session_issued_to(store, "owner")
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "nobody", "token": skey})
    assert resp.status_code == 401


def test_client_credentials_session_records_issuing_client(app):
    subj = Subject(provider="client_secret", subject_id="svc-rec")
    adapter = StubAdapter(result=AdapterResult(subject=subj, additional_claims={}, auth_context={}))
    _register(app, make_client_record("svc-rec", allowed_resources=["urn:svc:r1"],
                                      default_resources=["urn:svc:r1"], adapter_instance=adapter))
    app.config["IDP_CLAIM_MAPS"] = {}
    with app.test_client() as c:
        resp = c.post("/token", data={"client_id": "svc-rec",
                                      "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
    _, session = app.config["SESSION_STORE"].get_active_session_by_session_key(resp.get_json()["access_token"])
    assert session.session_metadata.system[ISSUED_TO_CLIENT] == "svc-rec"


def test_token_exchange_session_records_issuing_client(app, store):
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert resp.status_code == 200
    _, derived = store.get_active_session_by_session_key(resp.get_json()["access_token"])
    assert derived.session_metadata.system[ISSUED_TO_CLIENT] == "exchange-client"


def test_revoke_happy_path_service_session(app, store):
    """Revoking a service session also returns 200."""
    _make_revoke_client(app)
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid,
        session_type=SessionType.SERVICE,
        access_token=store.generate_session_key(),
        userinfo={"sub": "svc1"},
        realm="test",
    )

    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "revoke-client", "token": skey})
    assert resp.status_code == 200
    assert store.get_session_by_session_key(skey) == (None, None)


def test_revoke_missing_token_returns_200(app, store):
    """Missing token param -- 200 (RFC 7009 sec.2.2)."""
    _make_revoke_client(app)
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "revoke-client"})
    assert resp.status_code == 200


def test_revoke_unknown_token_returns_200(app, store):
    """Token that doesn't exist -- 200 (RFC 7009 sec.2.2)."""
    _make_revoke_client(app)
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "revoke-client", "token": "no-such-token"})
    assert resp.status_code == 200


def test_revoke_missing_client_id_returns_400(app, store):
    """No client_id -- 400."""
    _make_revoke_client(app)
    with app.test_client() as c:
        resp = c.post("/revoke", data={"token": "sometoken"})
    assert resp.status_code == 400


def test_revoke_unknown_client_returns_401(app, store):
    """Unknown client_id -- 401."""
    _make_revoke_client(app)
    with app.test_client() as c:
        resp = c.post("/revoke", data={"client_id": "ghost-client", "token": "sometoken"})
    assert resp.status_code == 401


def test_revoke_confidential_client_auth_failure_returns_401(app, store):
    """Confidential client with bad credentials is rejected before revocation."""
    adapter = DummyAdapter.from_dict({}, "revoke-conf")
    cr = make_client_record(
        client_id="revoke-conf",
        public=False,
        allowed_grant_types=["authorization_code"],
        allowed_resources=[_RESOURCE_TC],
        adapter_instance=adapter,
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(
        version="1", clients={"revoke-conf": cr}
    )
    _, skey = _create_user_session(store)
    import unittest.mock as _mock
    with _mock.patch.object(adapter, "authenticate",
                            side_effect=AdapterAuthError("bad secret", status=401,
                                                         error_code=OAuthError.UNAUTHORIZED_CLIENT.value)):
        with app.test_client() as c:
            resp = c.post("/revoke", data={"client_id": "revoke-conf", "token": skey})
    assert resp.status_code == 401
    # Session must NOT have been deleted
    assert store.get_session_by_session_key(skey) != (None, None)


def test_revoke_token_type_hint_ignored(app, store):
    """token_type_hint is accepted but ignored; revocation still succeeds."""
    _make_revoke_client(app)
    sid, skey = _create_user_session(store)

    with app.test_client() as c:
        resp = c.post("/revoke", data={
            "client_id":       "revoke-client",
            "token":           skey,
            "token_type_hint": "access_token",
        })
    assert resp.status_code == 200
    assert store.get_session_by_session_key(skey) == (None, None)


# ---------------------------------------------------------------------------
# device_code grant at /token (RFC 8628 sec 3.5)
# ---------------------------------------------------------------------------

DEVICE_CLIENT_ID = "device-poll-client"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def _make_device_poll_client(app):
    """Register a public device client in the app's CLIENT_REGISTRY."""
    cr = make_client_record(
        DEVICE_CLIENT_ID,
        public=True,
        allowed_grant_types=[DEVICE_GRANT],
        allowed_resources=["urn:test:resource"],
        allowed_scopes=["openid", "email"],
    )
    registry = ClientRegistry(version="1", clients={DEVICE_CLIENT_ID: cr})
    app.config["CLIENT_REGISTRY"] = registry


def _make_device_session(store):
    sid = "dev-sid-1"
    skey, session = store.create_session(
        session_id=sid,
        session_type=SessionType.DEVICE,
        access_token="dev-access-token",
        userinfo={"sub": "user1", "email": "u@example.com"},
        realm="test",
        id_token="idtok",
        refresh_token="rt",
        scopes="openid email",
    )
    return sid, skey, session


def test_device_token_missing_device_code(app, store):
    _make_device_poll_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":  DEVICE_CLIENT_ID,
            "grant_type": DEVICE_GRANT,
        })
    assert resp.status_code == 400


def test_device_token_expired_device_code(app, store):
    _make_device_poll_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "nonexistent-code",
        })
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "expired_token"


def test_device_token_client_id_mismatch(app, store):
    _make_device_poll_client(app)
    store.set_device_flow("mismatch-code", {
        "client_id": "other-client",
        "verified": False,
        "session_key": None,
        "interval": 0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "mismatch-code",
        })
    assert resp.status_code == 400


def test_device_token_slow_down(app, store, monkeypatch):
    _make_device_poll_client(app)
    frozen = int(time.time())
    monkeypatch.setattr(time, "time", lambda: frozen)
    store.set_device_flow("slow-code", {
        "client_id":    DEVICE_CLIENT_ID,
        "verified":     False,
        "session_key":  None,
        "interval":     3,
        "last_poll_at": frozen,
    }, ttl=60)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "slow-code",
        })
    assert resp.status_code == 429
    assert resp.get_json()["error"] == "slow_down"


def test_device_token_authorization_pending(app, store):
    _make_device_poll_client(app)
    store.set_device_flow("pending-code", {
        "client_id":   DEVICE_CLIENT_ID,
        "verified":    False,
        "session_key": None,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "pending-code",
        })
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "authorization_pending"


def test_device_token_success(app, store):
    _make_device_poll_client(app)
    sid, skey, session = _make_device_session(store)
    store.set_device_flow("success-code", {
        "client_id":   DEVICE_CLIENT_ID,
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)

    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "success-code",
        })
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["access_token"] == skey
    assert data["token_type"] == "bearer"
    assert "expires_in" in data
    # Device flow must be cleaned up
    assert store.get_device_flow("success-code") is None


def test_device_token_issued_audit_names_session(caplog, app, store):
    """device_token_issued carries the session id, joining the polling client's IP and user agent
    to the device_login event, which records the approving browser's."""
    _make_device_poll_client(app)
    sid, skey, session = _make_device_session(store)
    store.set_device_flow("audit-code", {
        "client_id":   DEVICE_CLIENT_ID,
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":   DEVICE_CLIENT_ID,
                "grant_type":  DEVICE_GRANT,
                "device_code": "audit-code",
            })
    assert resp.status_code == 200
    issued = [r.msg for r in caplog.records
              if isinstance(r.msg, dict) and r.msg.get("event") == "device_token_issued"]
    assert len(issued) == 1
    assert issued[0]["session_id"] == sid
    assert issued[0]["client_id"] == DEVICE_CLIENT_ID


def test_device_token_session_gone_returns_expired_token(caplog, app, store):
    """A verified flow whose session has ended returns expired_token, not a server error."""
    _make_device_poll_client(app)
    sid, skey, session = _make_device_session(store)
    store.delete_session(sid)
    store.set_device_flow("lost-code", {
        "client_id":   DEVICE_CLIENT_ID,
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with caplog.at_level(logging.INFO):
        with app.test_client() as c:
            resp = c.post("/token", data={
                "client_id":   DEVICE_CLIENT_ID,
                "grant_type":  DEVICE_GRANT,
                "device_code": "lost-code",
            })
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "expired_token"
    events = [r.msg["event"] for r in caplog.records if isinstance(r.msg, dict) and "event" in r.msg]
    assert "device_token_session_lost" in events


def test_device_token_flow_deleted_on_success(app, store):
    _make_device_poll_client(app)
    sid, skey, session = _make_device_session(store)
    store.set_device_flow("cleanup-code", {
        "client_id":   DEVICE_CLIENT_ID,
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "cleanup-code",
        })
    assert store.get_device_flow("cleanup-code") is None


def test_device_token_no_client_id_consistency_check_when_flow_has_none(app, store):
    """If flow has no client_id stored (legacy), any registered client may poll."""
    _make_device_poll_client(app)
    sid, skey, session = _make_device_session(store)
    store.set_device_flow("legacy-code", {
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   DEVICE_CLIENT_ID,
            "grant_type":  DEVICE_GRANT,
            "device_code": "legacy-code",
        })
    assert resp.status_code == 200


def test_device_token_unregistered_client_rejected_by_default(app, store):
    """Unknown client_id is rejected at /token when DEVICE_ALLOW_UNREGISTERED_CLIENTS is not set."""
    _make_device_poll_client(app)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   "nobody",
            "grant_type":  DEVICE_GRANT,
            "device_code": "any-code",
        })
    assert resp.status_code == 401


def test_device_token_unregistered_client_allowed_when_configured(app, store):
    """Unknown client_id succeeds at /token when DEVICE_ALLOW_UNREGISTERED_CLIENTS=True."""
    _make_device_poll_client(app)
    app.config["ALLOW_UNREGISTERED_CLIENTS"] = True
    sid, skey, session = _make_device_session(store)
    store.set_device_flow("unregistered-code", {
        "client_id":   "unknown-client",
        "verified":    True,
        "session_key": skey,
        "interval":    0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":   "unknown-client",
            "grant_type":  DEVICE_GRANT,
            "device_code": "unregistered-code",
        })
    assert resp.status_code == 200
    assert resp.get_json()["access_token"] == skey


# ===========================================================================
# Per-client rate limit tests
# ===========================================================================

def _tight_limiter():
    """A single-token limiter that fires on the second call for the same key."""
    return FixedWindowJitterLimiter(limit=1, window_sec=60, seed=42)


def test_client_credentials_per_client_rate_limit_returns_429(app, store):
    """Second client_credentials request from the same client_id within the window is rate-limited."""
    subj = Subject(provider="stub", subject_id="svc-rl")
    ar = AdapterResult(subject=subj, additional_claims={}, auth_context={})
    adapter = StubAdapter(result=ar)
    cr = make_client_record(
        "rl-creds-client",
        allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
        allowed_resources=["urn:svc:r1"],
        default_resources=["urn:svc:r1"],
        allowed_scopes=["s1"],
        default_scopes=["s1"],
        adapter_instance=adapter,
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={"rl-creds-client": cr})
    # Disable IP decorator; set per-client bucket to limit=1.
    app.config["ENABLE_RATE_LIMITING"] = False
    app.extensions["rate_limits"]["30_per_min"] = _tight_limiter()

    with app.test_client() as c:
        c.post("/token", data={"client_id": "rl-creds-client",
                               "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
        r2 = c.post("/token", data={"client_id": "rl-creds-client",
                                    "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value})
    assert r2.status_code == 429
    assert r2.get_json()["error"] == "rate_limited"


def test_revoke_per_client_rate_limit_returns_429(app, store):
    """Second revoke request from the same client_id within the window is rate-limited."""
    cr = make_client_record(
        "rl-revoke-client",
        public=True,
        allowed_grant_types=["authorization_code"],
        allowed_resources=[_RESOURCE_TC],
    )
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={"rl-revoke-client": cr})
    app.config["ENABLE_RATE_LIMITING"] = False
    app.extensions["rate_limits"]["30_per_min"] = _tight_limiter()

    with app.test_client() as c:
        c.post("/revoke", data={"client_id": "rl-revoke-client", "token": "any-token"})
        r2 = c.post("/revoke", data={"client_id": "rl-revoke-client", "token": "any-token"})
    assert r2.status_code == 429
    assert r2.get_json()["error"] == "rate_limited"


def test_token_exchange_per_client_rate_limit_returns_429(app, store):
    """Second token_exchange request from the same client_id within the window is rate-limited."""
    _make_exchange_client(app)
    _, skey = _create_subject_session(store)
    app.config["ENABLE_RATE_LIMITING"] = False
    app.extensions["rate_limits"]["30_per_min"] = _tight_limiter()

    with app.test_client() as c:
        c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
        r2 = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
        })
    assert r2.status_code == 429
    assert r2.get_json()["error"] == "rate_limited"


# ---------------------------------------------------------------------------
# Client required_claims at /token (ADR-0002 Addendum A): every grant applies it
# ---------------------------------------------------------------------------

_RC_GROUP = "https://auth.example.org/group-a"
_RC_REQUIREMENT = {"groups": [_RC_GROUP]}


def _require(app, client_id, required_claims=None):
    """Replace a registered client with a copy that carries required_claims."""
    registry = app.config["CLIENT_REGISTRY"]
    rec = dataclasses.replace(registry.get(client_id), required_claims=required_claims or _RC_REQUIREMENT)
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={client_id: rec})


def _member_session(store, *, groups, session_type=SessionType.USER):
    sid = store.generate_session_id()
    skey, _ = store.create_session(
        session_id=sid,
        session_type=session_type,
        access_token=store.generate_session_key(),
        userinfo={"sub": "u1", "email": "u@example.com", "groups": groups},
        realm="test",
        scopes="openid email",
        allowed_resources=[_RESOURCE_TC],
    )
    return sid, skey


def _redeem(c, code):
    return c.post("/token", data={
        "client_id":     "authz-client",
        "grant_type":    "authorization_code",
        "code":          code,
        "redirect_uri":  _REDIRECT_URI_TC,
        "code_verifier": _VERIFIER,
    })


def test_authz_code_required_claims_met(app, store):
    _make_authz_client(app)
    _require(app, "authz-client")
    sid, skey = _member_session(store, groups=[{"id": _RC_GROUP}])
    code, _ = _store_code(store, session_id=sid, code_challenge=_s256(_VERIFIER), code_challenge_method="S256")
    with app.test_client() as c:
        resp = _redeem(c, code)
    assert resp.status_code == 200
    assert resp.get_json()["access_token"] == skey


def test_authz_code_required_claims_unmet_refused_and_session_ended(caplog, app, store):
    """A requirement added between code issuance and redemption still applies."""
    _make_authz_client(app)
    _require(app, "authz-client")
    sid, _ = _member_session(store, groups=[{"id": "https://auth.example.org/other"}])
    code, _ = _store_code(store, session_id=sid, code_challenge=_s256(_VERIFIER), code_challenge_method="S256")
    with caplog.at_level(logging.INFO), app.test_client() as c:
        resp = _redeem(c, code)
    assert resp.status_code == 400
    assert store.get_session_data(sid) is None
    [event] = _audit_records(caplog, "client_claims_denied")
    assert event["stage"] == "token"
    assert event["grant_type"] == "authorization_code"
    assert event["unmet_claims"] == ["groups"]
    assert event["session_id"] == sid
    assert not _audit_records(caplog, "token_issued_from_authz_code")


def test_token_exchange_required_claims_unmet_refused(caplog, app, store):
    """The exchanging client's requirement applies to the subject it would act for."""
    _make_exchange_client(app)
    _require(app, "exchange-client", {"roles": ["curator"]})
    sid, skey = _member_session(store, groups=[])
    with caplog.at_level(logging.INFO), app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           _RESOURCE_TC,
        })
    assert resp.status_code == 400
    [event] = _audit_records(caplog, "client_claims_denied")
    assert event["grant_type"] == _TOKEN_EXCHANGE_GRANT
    assert event["unmet_claims"] == ["roles"]
    assert event["base_session_id"] == sid
    # the subject's own session is not touched
    assert store.get_session_data(sid) is not None


def test_token_exchange_required_claims_met(app, store):
    _make_exchange_client(app)
    _require(app, "exchange-client")
    _, skey = _member_session(store, groups=[{"id": _RC_GROUP}])
    with app.test_client() as c:
        resp = c.post("/token", data={
            "client_id":          "exchange-client",
            "grant_type":         _TOKEN_EXCHANGE_GRANT,
            "subject_token":      skey,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "resource":           _RESOURCE_TC,
        })
    assert resp.status_code == 200


def _device_flow_for(store, code, skey):
    store.set_device_flow(code, {
        "client_id":    DEVICE_CLIENT_ID,
        "verified":     True,
        "session_key":  skey,
        "interval":     0,
        "last_poll_at": 0,
    }, ttl=60)


def _poll(c, code):
    return c.post("/token", data={"client_id": DEVICE_CLIENT_ID, "grant_type": DEVICE_GRANT, "device_code": code})


def test_device_token_required_claims_unmet_access_denied(caplog, app, store):
    _make_device_poll_client(app)
    _require(app, DEVICE_CLIENT_ID)
    sid, skey = _member_session(store, groups=[], session_type=SessionType.DEVICE)
    _device_flow_for(store, "rc-device", skey)
    with caplog.at_level(logging.INFO), app.test_client() as c:
        resp = _poll(c, "rc-device")
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "access_denied"
    assert store.get_session_data(sid) is None
    assert store.get_device_flow("rc-device") is None
    [event] = _audit_records(caplog, "client_claims_denied")
    assert event["grant_type"] == DEVICE_GRANT


def test_device_token_required_claims_met(app, store):
    _make_device_poll_client(app)
    _require(app, DEVICE_CLIENT_ID)
    _, skey = _member_session(store, groups=[{"id": _RC_GROUP}], session_type=SessionType.DEVICE)
    _device_flow_for(store, "rc-device-ok", skey)
    with app.test_client() as c:
        resp = _poll(c, "rc-device-ok")
    assert resp.status_code == 200
    assert resp.get_json()["access_token"] == skey


def test_device_token_flow_denied_at_callback_returns_access_denied(app, store):
    _make_device_poll_client(app)
    store.set_device_flow("rc-denied", {
        "client_id":    DEVICE_CLIENT_ID,
        "verified":     True,
        "denied":       True,
        "session_key":  None,
        "interval":     0,
        "last_poll_at": 0,
    }, ttl=60)
    with app.test_client() as c:
        resp = _poll(c, "rc-denied")
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "access_denied"
    assert store.get_device_flow("rc-denied") is None


def _service_client(app, required_claims, additional_claims=None):
    subj = Subject(provider="client_secret", subject_id="svc-rc")
    adapter = StubAdapter(result=AdapterResult(subject=subj, additional_claims={},
                                               auth_context={"type": "client_secret"}), raise_exc=None)
    rec = make_client_record(
        "svc-rc",
        allowed_grant_types=[token_mod.GrantType.CLIENT_CREDENTIALS.value],
        allowed_resources=["urn:svc:r1"],
        allowed_scopes=["s1"],
        default_resources=["urn:svc:r1"],
        default_scopes=["s1"],
        adapter_instance=adapter,
        additional_claims=additional_claims,
    )
    rec = dataclasses.replace(rec, required_claims=required_claims)
    app.config["CLIENT_REGISTRY"] = ClientRegistry(version="1", clients={"svc-rc": rec})


def test_client_credentials_required_claims(app):
    """A service subject's claims (client additional_claims) are checked the same way."""
    form = {"client_id": "svc-rc", "grant_type": token_mod.GrantType.CLIENT_CREDENTIALS.value}
    _service_client(app, {"roles": ["ingest"]}, additional_claims={"roles": ["ingest"]})
    with app.test_client() as c:
        assert c.post("/token", data=form).status_code == 200
    _service_client(app, {"roles": ["ingest"]}, additional_claims={"roles": ["read"]})
    with app.test_client() as c:
        assert c.post("/token", data=form).status_code == 400
