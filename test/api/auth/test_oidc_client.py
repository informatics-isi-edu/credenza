#
# Copyright 2025 University of Southern California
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
import json
import time
import pytest
import requests
from types import SimpleNamespace
from authlib.integrations.requests_client import OAuth2Session
from joserfc import jwt
from joserfc.errors import (
    BadSignatureError, ExpiredTokenError, InvalidClaimError, InvalidKeyIdError, MissingClaimError,
    UnsupportedAlgorithmError,
)
from joserfc.jwk import ECKey, RSAKey
from credenza.api.auth.oidc_client import (
    OIDCClientFactory, OIDCClient, _claims_summary, DEFAULT_IDP_HTTP_TIMEOUT, id_token_signing_algs,
)

# Shared profile fixtures
@pytest.fixture
def profile_file(tmp_path, monkeypatch):
    # Create a temporary client secret file
    data = {"client_id": "cid", "client_secret": "csecret"}
    file = tmp_path / "secret.json"
    file.write_text(json.dumps(data))
    monkeypatch.setenv("FLASK_ENV", "testing")
    return str(file)

@pytest.fixture
def discovery_metadata(discovery_response, monkeypatch):
    meta = discovery_response
    # Mock requests.get for discovery
    def fake_get(url, *args, **kwargs):
        if url.endswith(".well-known/openid-configuration"):
            resp = SimpleNamespace()
            resp.status_code = 200
            resp.json = lambda: meta
            resp.raise_for_status = lambda: None
            return resp
        elif url == meta["jwks_uri"]:
            jwk_set = {"keys": [{"kty": "oct", "kid": "1", "k": "abc", "alg": "HS256"}]}
            resp = SimpleNamespace()
            resp.status_code = 200
            resp.json = lambda: jwk_set
            resp.raise_for_status = lambda: None
            return resp
        else:
            raise ValueError("Unexpected URL")
    monkeypatch.setattr(requests, "get", fake_get)
    return meta

class _FakeAuthSession:
    def __init__(self):
        self.called_with_url = None
        self.called_with_kwargs = None

    def create_authorization_url(self, url, **kwargs):
        self.called_with_url = url
        self.called_with_kwargs = kwargs
        return ("https://idp.example/authorize?ok=1", "STATE123")

# Factory tests
def test_factory_unknown_realm(profile_file):
    factory = OIDCClientFactory({})
    with pytest.raises(ValueError):
        factory.get_client("unknown")

def test_factory_caches_client(profile_file, discovery_metadata, monkeypatch):
    profile = {"client_secret_file": profile_file, "discovery_url": "https://iss/.well-known/openid-configuration"}
    factory = OIDCClientFactory({"r1": profile})
    c1 = factory.get_client("r1")
    c2 = factory.get_client("r1")
    assert c1 is c2

# OIDCClient tests
@pytest.fixture
def client(discovery_metadata, profile_file):
    profile = {"client_secret_file": profile_file, "discovery_url": "https://iss/.well-known/openid-configuration"}
    return OIDCClient(profile)

def test_client_loads_secret(client):
    assert client.client_id == "cid"
    assert client.client_secret == "csecret"
    assert client.authorize_url.endswith("/auth")
    assert client.token_url.endswith("/token")

def test_jwks_load_and_expiry(client, monkeypatch):
    client._jwks_fetched_at = time.time() - 100000
    client._load_jwks()
    assert client.jwks.keys
    assert not client._jwks_expired(ttl=3600)


# Mock underlying OAuth2Session for token exchange
class DummySession:
    def __init__(self, status_code=200, exc=None):
        self._status = status_code
        self._exc = exc

    def revoke_token(self, url, token, token_type_hint, **kwargs):
        if self._exc:
            raise self._exc
        return SimpleNamespace(status_code=self._status)

    def fetch_token(self, url, **kwargs):
        return {"access_token": "at", "refresh_token": "rt", "id_token": "itok"}
    def refresh_token(self, url, **kwargs):
        return {"access_token": "at2", "expires_in": 3600}


@pytest.fixture(autouse=True)
def patch_oauth(request, monkeypatch):
    if request.node.get_closest_marker("skip_oauth_patch"):
        return
    monkeypatch.setattr(OIDCClient, "get_oauth_session", lambda self, **kw: DummySession())

@pytest.mark.skip_oauth_patch
def test_get_oauth_session(client):
    o1 = client.get_oauth_session()
    assert isinstance(o1, OAuth2Session)

def test_exchange_and_refresh(client):
    tok = client.exchange_code_for_tokens("code", "https://cb", "state")
    assert tok["access_token"] == "at"
    # Test dependent token fetch
    token = client.fetch_dependent_tokens("at", grant_type="urn:ietf:params:oauth:grant-type:token-exchange")
    assert token["access_token"] == "at"
    # Refresh access token
    new_tok = client.refresh_access_token("rtok")
    assert new_tok["access_token"] == "at2"

def test_fetch_userinfo(client, monkeypatch):
    # Mock requests.get for userinfo
    resp = SimpleNamespace(status_code=200, json=lambda: {"sub": "u1"}, raise_for_status=lambda: None)
    monkeypatch.setattr(requests, "get", lambda url, headers: resp)
    ui = client.fetch_userinfo("tk")
    assert ui["sub"] == "u1"

# ID token validation, with tokens really signed by a test IdP's keys

RSA_KEY = RSAKey.generate_key(2048, parameters={"kid": "rsa-1"})
ROTATED_RSA_KEY = RSAKey.generate_key(2048, parameters={"kid": "rsa-2"})
EC_KEY = ECKey.generate_key("P-256", parameters={"kid": "ec-1"})
NONCE = "nonce-1"


@pytest.fixture
def idp(discovery_response, monkeypatch):
    """A test IdP: discovery metadata and a JWK set (state["keys"]), counting JWKS fetches."""
    state = {"meta": dict(discovery_response), "keys": [RSA_KEY], "jwks_fetches": 0}

    def fake_get(url, *args, **kwargs):
        if url.endswith(".well-known/openid-configuration"):
            body = state["meta"]
        elif url == state["meta"]["jwks_uri"]:
            state["jwks_fetches"] += 1
            body = {"keys": [k.as_dict(private=False) for k in state["keys"]]}
        else:
            raise ValueError(f"Unexpected URL {url}")
        return SimpleNamespace(status_code=200, json=lambda: body, raise_for_status=lambda: None)
    monkeypatch.setattr(requests, "get", fake_get)
    return state


def idp_client(profile_file, **profile):
    return OIDCClient(dict({"client_secret_file": profile_file,
                            "discovery_url": "https://issuer/.well-known/openid-configuration"}, **profile))


def id_token(key=RSA_KEY, alg="RS256", **overrides):
    """An ID token signed with key; an override of None drops that claim."""
    now = int(time.time())
    claims = {"iss": "https://issuer", "sub": "user-1", "aud": "cid", "exp": now + 300, "iat": now,
              "nonce": NONCE}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode({"alg": alg, "kid": key.kid}, claims, key, algorithms=[alg])


def test_validate_id_token_returns_the_claims(idp, profile_file):
    claims = idp_client(profile_file).validate_id_token(id_token(), NONCE)
    assert claims["sub"] == "user-1" and claims["aud"] == "cid"


def test_validate_id_token_audience_list(idp, profile_file):
    client = idp_client(profile_file)
    assert client.validate_id_token(id_token(aud=["other", "cid"]), NONCE)["sub"] == "user-1"
    with pytest.raises(InvalidClaimError):
        client.validate_id_token(id_token(aud=["other"]), NONCE)


@pytest.mark.parametrize("overrides, error", [
    ({"iss": "https://elsewhere"}, InvalidClaimError),
    ({"aud": "other"}, InvalidClaimError),
    ({"sub": None}, MissingClaimError),
    ({"exp": None}, MissingClaimError),
    ({"iat": None}, MissingClaimError),
    ({"exp": int(time.time()) - 300}, ExpiredTokenError),        # beyond the 120 s leeway
    ({"iat": int(time.time()) + 300}, InvalidClaimError),        # issued in the future
    ({"nonce": None}, MissingClaimError),                        # a nonce was sent
    ({"nonce": "other"}, InvalidClaimError),
])
def test_validate_id_token_refusals(idp, profile_file, overrides, error):
    with pytest.raises(error):
        idp_client(profile_file).validate_id_token(id_token(**overrides), NONCE)


def test_validate_id_token_leeway(idp, profile_file):
    client = idp_client(profile_file)
    now = int(time.time())
    assert client.validate_id_token(id_token(exp=now - 60, iat=now + 60), NONCE)


def test_validate_id_token_without_a_nonce_sent(idp, profile_file):
    assert idp_client(profile_file).validate_id_token(id_token(nonce=None))["sub"] == "user-1"


def test_validate_id_token_bad_signature(idp, profile_file):
    forged = RSAKey.generate_key(2048, parameters={"kid": RSA_KEY.kid})  # same kid, other key
    with pytest.raises(BadSignatureError):
        idp_client(profile_file).validate_id_token(id_token(key=forged), NONCE)


def test_validate_id_token_algorithm_not_allowed(idp, profile_file):
    idp["keys"] = [RSA_KEY, EC_KEY]
    with pytest.raises(UnsupportedAlgorithmError):  # RS256 only, by default
        idp_client(profile_file).validate_id_token(id_token(key=EC_KEY, alg="ES256"), NONCE)


def test_validate_id_token_algorithms_from_discovery(idp, profile_file):
    idp["keys"] = [RSA_KEY, EC_KEY]
    idp["meta"]["id_token_signing_alg_values_supported"] = ["ES256", "RS256"]
    client = idp_client(profile_file)
    assert client.validate_id_token(id_token(key=EC_KEY, alg="ES256"), NONCE)["sub"] == "user-1"


def test_validate_id_token_algorithms_profile_override(idp, profile_file):
    idp["keys"] = [RSA_KEY, EC_KEY]
    idp["meta"]["id_token_signing_alg_values_supported"] = ["ES256", "RS256"]
    client = idp_client(profile_file, id_token_signing_algs=["RS256"])
    assert client.id_token_signing_algs == ["RS256"]
    with pytest.raises(UnsupportedAlgorithmError):
        client.validate_id_token(id_token(key=EC_KEY, alg="ES256"), NONCE)


def test_id_token_signing_algs_choice():
    assert id_token_signing_algs({}, {}) == ["RS256"]
    assert id_token_signing_algs({}, {"id_token_signing_alg_values_supported": ["RS256", "PS256"]}) == \
        ["RS256", "PS256"]
    assert id_token_signing_algs({"id_token_signing_algs": "ES256"}, {}) == ["ES256"]
    # unsigned and HMAC algorithms are never accepted, whatever the IdP advertises
    assert id_token_signing_algs({}, {"id_token_signing_alg_values_supported": ["none", "HS256", "RS256"]}) == \
        ["RS256"]
    with pytest.raises(ValueError, match="No usable ID token signing algorithm"):
        id_token_signing_algs({}, {"id_token_signing_alg_values_supported": ["none", "HS256"]})


def test_rotated_key_fetches_the_key_set_again(idp, profile_file):
    client = idp_client(profile_file)
    client.validate_id_token(id_token(), NONCE)
    assert idp["jwks_fetches"] == 1
    idp["keys"] = [ROTATED_RSA_KEY]  # the IdP rotates its signing key
    client._jwks_fetched_at -= 61
    assert client.validate_id_token(id_token(key=ROTATED_RSA_KEY), NONCE)["sub"] == "user-1"
    assert idp["jwks_fetches"] == 2


def test_unknown_key_refetch_is_rate_limited(idp, profile_file):
    client = idp_client(profile_file)
    client.validate_id_token(id_token(), NONCE)
    idp["keys"] = [ROTATED_RSA_KEY]
    with pytest.raises(InvalidKeyIdError):  # the set was fetched under a minute ago
        client.validate_id_token(id_token(key=ROTATED_RSA_KEY), NONCE)
    assert idp["jwks_fetches"] == 1


def test_unknown_key_after_refetch_is_refused(idp, profile_file):
    client = idp_client(profile_file)
    client.validate_id_token(id_token(), NONCE)
    client._jwks_fetched_at -= 61
    stranger = RSAKey.generate_key(2048, parameters={"kid": "unknown"})
    with pytest.raises(InvalidKeyIdError):
        client.validate_id_token(id_token(key=stranger), NONCE)
    assert idp["jwks_fetches"] == 2  # fetched again once, not in a loop


def test_jwks_and_discovery_fetches_use_the_timeout(discovery_response, profile_file, monkeypatch):
    timeouts = []

    def fake_get(url, timeout=None, **kwargs):
        timeouts.append(timeout)
        body = discovery_response if url.endswith("openid-configuration") else \
            {"keys": [RSA_KEY.as_dict(private=False)]}
        return SimpleNamespace(status_code=200, json=lambda: body, raise_for_status=lambda: None)
    monkeypatch.setattr(requests, "get", fake_get)
    client = idp_client(profile_file, http_timeout=7)
    client._load_jwks()
    assert timeouts == [7, 7]

def test_introspect_and_validate_access_token(client, monkeypatch):
    # Setup introspection endpoint
    client.introspect_url = "https://iss/introspect"

    # Define valid introspection response
    valid = {
        "active": True,
        "exp": time.time() + 100,
        "iat": time.time() - 100,
        "iss": client.issuer,
        "aud": [client.client_id]
    }

    # Mock the OAuth2Session returned by get_oauth_session
    mock_session = SimpleNamespace(
        introspect_token=lambda url, token, token_type_hint, **kwargs: SimpleNamespace(
            json=lambda: valid
        )
    )
    monkeypatch.setattr(client, "get_oauth_session", lambda: mock_session)

    # Test introspect_token
    result = client.introspect_token("at")
    assert result["active"]

    # Test validate_access_token
    claims = client.validate_access_token("at", required_audience=client.client_id)
    assert claims["active"]

# Error conditions
def test_validate_access_token_inactive(client, monkeypatch):
    client.introspect_url = "https://iss/introspect"
    resp = SimpleNamespace(status_code=200, json=lambda: {"active": False}, raise_for_status=lambda: None)
    monkeypatch.setattr(requests, "post", lambda url, data, auth: resp)
    with pytest.raises(ValueError):
        client.validate_access_token("at")

def test_introspect_not_configured(client):
    client.introspect_url = None
    with pytest.raises(NotImplementedError):
        client.introspect_token("at")

def test_validate_access_token_not_configured(client):
    client.introspect_url = None
    with pytest.raises(NotImplementedError):
        client.validate_access_token("at")


def test_manual_endpoints(monkeypatch, dummy_profile, profile_file):
    # Test client with manual profiles
    dummy_profile["client_secret_file"] = profile_file

    oc = OIDCClient(dummy_profile)

    assert oc.authorize_url == "https://issuer/auth"
    assert oc.introspect_url == "https://issuer/instrospect"
    assert oc.revocation_url == "https://issuer/token/revoke"


def test_token_calls_pass_an_http_timeout(monkeypatch, client):
    # Refresh, dependent-token and revocation calls can run while a session lock is held,
    # so each must carry a timeout rather than wait on the IdP indefinitely.
    seen = []

    class RecordingSession(DummySession):
        def refresh_token(self, url, **kwargs):
            seen.append(("refresh", kwargs.get("timeout")))
            return {"access_token": "at2", "expires_in": 3600}

        def fetch_token(self, url, **kwargs):
            seen.append(("fetch", kwargs.get("timeout")))
            return {"access_token": "at"}

        def revoke_token(self, url, token, token_type_hint, **kwargs):
            seen.append(("revoke", kwargs.get("timeout")))
            return SimpleNamespace(status_code=200)

    monkeypatch.setattr(OIDCClient, "get_oauth_session", lambda self, **kw: RecordingSession())
    client.revocation_url = "https://iss/revoke"
    client.refresh_access_token("rt")
    client.fetch_dependent_tokens("at", grant_type="urn:globus:auth:grant_type:dependent_token")
    client.revoke_token("openid", "at")
    assert seen == [("refresh", DEFAULT_IDP_HTTP_TIMEOUT), ("fetch", DEFAULT_IDP_HTTP_TIMEOUT),
                    ("revoke", DEFAULT_IDP_HTTP_TIMEOUT)]
    assert DEFAULT_IDP_HTTP_TIMEOUT == 15


def test_revoke_token_success(monkeypatch, client):
    # stub out get_oauth_session -> returns DummySession(200)
    monkeypatch.setattr(client, "get_oauth_session", lambda: DummySession(status_code=200))
    assert client.revoke_token("openid", "tok", token_type_hint="access_token") is True


def test_revoke_token_http_failure(monkeypatch, client):
    # status != 200 -> False
    monkeypatch.setattr(client, "get_oauth_session", lambda: DummySession(status_code=400))
    assert client.revoke_token("openid", "tok", token_type_hint="refresh_token") is False


def test_revoke_token_exception(monkeypatch, client):
    # network or other exception -> False
    err = RuntimeError("boom")
    monkeypatch.setattr(client, "get_oauth_session", lambda: DummySession(exc=err))
    assert client.revoke_token("openid", "tok") is False

@pytest.mark.skip_oauth_patch
def test_create_auth_url_pkce_add_offline_access(client, monkeypatch):
    fake_sess = _FakeAuthSession()
    captured = {}

    # get_oauth_session should receive S256 + augmented scope
    def fake_get_oauth_session(**kw):
        captured["kwargs"] = kw
        return fake_sess

    # deterministic code_verifier
    monkeypatch.setattr("credenza.api.auth.oidc_client.token_urlsafe", lambda n: "VERIF123")
    monkeypatch.setattr(client, "get_oauth_session", fake_get_oauth_session)

    url, state, code_verifier = client.create_authorization_url(
        use_pkce=True,
        request_offline_access_scope=True,
        nonce="N",
        redirect_uri="https://app.example/callback",
    )

    assert url.startswith("https://idp.example/authorize")
    assert state == "STATE123"
    assert code_verifier == "VERIF123"

    gok = captured["kwargs"]
    assert gok["code_challenge_method"] == "S256"
    expected_scope = client.scope + " offline_access" if "offline_access" not in client.scope else client.scope
    assert gok["scope"] == expected_scope  # device flow adds offline_access if missing

    assert fake_sess.called_with_url == client.authorize_url
    assert fake_sess.called_with_kwargs["code_verifier"] == "VERIF123"
    assert fake_sess.called_with_kwargs["nonce"] == "N"
    assert fake_sess.called_with_kwargs["redirect_uri"] == "https://app.example/callback"


@pytest.mark.skip_oauth_patch
def test_create_auth_url_no_pkce_no_scope_override(client, monkeypatch):
    fake_sess = _FakeAuthSession()
    captured = {}

    def fake_get_oauth_session(**kw):
        captured["kwargs"] = kw
        return fake_sess

    # ensure token_urlsafe would fail if called (it shouldn't be)
    def _boom(_):
        raise AssertionError("token_urlsafe must not be called when use_pkce=False")
    monkeypatch.setattr("credenza.api.auth.oidc_client.token_urlsafe", _boom)
    monkeypatch.setattr(client, "get_oauth_session", fake_get_oauth_session)

    url, state, code_verifier = client.create_authorization_url(
        use_pkce=False,
        request_offline_access_scope=False,
        prompt="login",
    )

    assert url.startswith("https://idp.example/authorize")
    assert state == "STATE123"
    assert code_verifier is None

    gok = captured["kwargs"]
    assert gok["code_challenge_method"] is None
    assert gok["scope"] is None  # no device flow -> don't override scope

    assert "code_verifier" not in fake_sess.called_with_kwargs  # not forwarded
    assert fake_sess.called_with_kwargs["prompt"] == "login"     # extras forwarded


@pytest.mark.skip_oauth_patch
def test_create_auth_url_device_scope_already_has_offline_access(client, monkeypatch):
    # Ensure client.scope already contains offline_access
    if "offline_access" not in client.scope:
        client.scope = client.scope + " offline_access"

    fake_sess = _FakeAuthSession()
    captured = {}

    def fake_get_oauth_session(**kw):
        captured["kwargs"] = kw
        return fake_sess

    monkeypatch.setattr("credenza.api.auth.oidc_client.token_urlsafe", lambda n: "VERIFXYZ")
    monkeypatch.setattr(client, "get_oauth_session", fake_get_oauth_session)

    url, state, code_verifier = client.create_authorization_url(
        use_pkce=True,
        request_offline_access_scope=True,
        nonce="NN",
    )

    assert state == "STATE123"
    assert code_verifier == "VERIFXYZ"

    gok = captured["kwargs"]
    assert gok["code_challenge_method"] == "S256"
    # Since offline_access already in client.scope, method should NOT pass scope override
    assert gok["scope"] is None

    assert fake_sess.called_with_kwargs["code_verifier"] == "VERIFXYZ"
    assert fake_sess.called_with_kwargs["nonce"] == "NN"


def test_claims_summary_omits_claim_values():
    """
    _claims_summary must expose claim names but not their values.

    Decoded token payloads carry email, display name, group and role
    memberships, and RAS passport/visa entitlements. These are logged at DEBUG,
    which is enabled in at least one production deployment, so withholding the
    values is a security invariant.
    """
    claims = {
        "sub": "user-123",
        "iss": "https://idp.example.org",
        "aud": "cid",
        "exp": 1234567890,
        "email": "someone@example.org",
        "name": "Some One",
        "groups": ["cz-admins", "m2m-deriva-data-ingest"],
        "ga4gh_passport_v1": ["a.visa.jwt.value"],
    }
    rendered = _claims_summary(claims)

    # sensitive values withheld
    for secret in ("someone@example.org", "Some One", "cz-admins",
                   "m2m-deriva-data-ingest", "a.visa.jwt.value"):
        assert secret not in rendered

    # routing claims and claim names retained for diagnostics
    assert "sub=user-123" in rendered
    assert "iss=https://idp.example.org" in rendered
    assert "email" in rendered and "groups" in rendered


def test_claims_summary_survives_bad_input():
    """A summary failure must not raise into the caller's validation path."""
    assert _claims_summary(None) == "<claims unavailable>"
