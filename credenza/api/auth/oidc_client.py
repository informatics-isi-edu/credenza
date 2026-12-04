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
import os
import json
import time
import requests
import logging
from secrets import token_urlsafe
from authlib.integrations.requests_client import OAuth2Session
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError
from joserfc.jwk import KeySet
from joserfc.jwt import JWTClaimsRegistry

logger = logging.getLogger(__name__)

# ID token signing algorithms when neither the IdP profile nor the discovery metadata names
# any: RS256 is the one OIDC Core requires every provider to support.
DEFAULT_ID_TOKEN_SIGNING_ALGS = ("RS256",)

# Never accepted, whatever the IdP advertises: "none" is unsigned, and the HMAC algorithms
# would be keyed by the client secret, not by the IdP's published keys.
_REFUSED_ID_TOKEN_SIGNING_ALGS = {"none", "HS256", "HS384", "HS512"}

# Seconds allowed for clock skew when checking exp and iat.
ID_TOKEN_LEEWAY = 120

# How long a fetched JWK set is used before it is fetched again, and the least time between
# two fetches when an ID token names a key the set does not have (the IdP rotated its keys).
JWKS_TTL = 86400
JWKS_REFETCH_MIN_INTERVAL = 60


def id_token_signing_algs(profile, metadata):
    """The algorithms an ID token may be signed with: the profile's id_token_signing_algs,
    else the discovery metadata's id_token_signing_alg_values_supported, else RS256. The
    unsigned and HMAC algorithms are always removed."""
    configured = profile.get("id_token_signing_algs")
    advertised = metadata.get("id_token_signing_alg_values_supported")
    algs = configured or advertised or DEFAULT_ID_TOKEN_SIGNING_ALGS
    if isinstance(algs, str):
        algs = [algs]
    allowed = [alg for alg in algs if alg not in _REFUSED_ID_TOKEN_SIGNING_ALGS]
    if not allowed:
        source = "id_token_signing_algs" if configured else "the discovery metadata"
        raise ValueError(f"No usable ID token signing algorithm in {source}: {list(algs)}")
    return allowed


def _claims_summary(claims):
    """Summarize token claims for logging without emitting their values.

    A decoded token payload carries identity and authorization data -- email,
    name, group and role memberships, and for the RAS realm the passport and
    visa claims describing dataset entitlements. Only the routing claims needed
    to correlate a request are logged, plus the set of claim names present.
    """
    try:
        return (f"sub={claims.get('sub')} iss={claims.get('iss')} "
                f"aud={claims.get('aud')} exp={claims.get('exp')} "
                f"claim_names={sorted(claims.keys())}")
    except Exception:
        return "<claims unavailable>"


class OIDCClientFactory:
    def __init__(self, profile_map):
        """
        Initialize the factory with a map of realm -> profile dicts.
        Each profile should include client_id, client_secret, discovery_url or manual endpoints.
        """
        self.profile_map = profile_map
        self._client_cache = {}

    def get_client(self, realm, native_client=False):
        if realm not in self.profile_map:
            raise ValueError(f"Unknown realm: {realm}")
        cache_key = realm if not native_client else realm + "_native"
        if cache_key not in self._client_cache:
            profile = self.profile_map[realm]
            self._client_cache[cache_key] = OIDCClient(profile, native_client)
        return self._client_cache[cache_key]


# Seconds to wait for the IdP on token refresh, dependent-token and revocation calls. These run
# while holding a session lock (see session_lock), so they must not block indefinitely.
DEFAULT_IDP_HTTP_TIMEOUT = 15


class OIDCClient:
    def __init__(self, profile, native_client=False):
        self.client_secret_file = profile["client_secret_file"]
        self.scope = profile.get("scopes", "openid email profile")
        self.redirect_uri = profile.get("redirect_uri")
        self.profile = profile
        self.native_client = native_client
        self.http_timeout = profile.get("http_timeout", DEFAULT_IDP_HTTP_TIMEOUT)

        discovery_url = profile.get("discovery_url")
        metadata = {}
        if discovery_url:
            metadata = self._fetch_discovery_metadata(discovery_url, timeout=self.http_timeout)

        # Pick each endpoint from profile first, then fall back to metadata
        self.authorize_url = profile.get("authorize_url") or metadata.get("authorization_endpoint")
        self.token_url = profile.get("token_url") or metadata.get("token_endpoint")
        self.revocation_url = profile.get("revocation_url") or metadata.get("revocation_endpoint")
        self.userinfo_url = profile.get("userinfo_url") or metadata.get("userinfo_endpoint")
        self.introspect_url = profile.get("introspect_url") or metadata.get("introspection_endpoint")
        self.logout_url = profile.get("logout_url") or metadata.get("end_session_endpoint")
        self.jwks_uri = profile.get("jwks_uri") or metadata.get("jwks_uri")
        self.issuer = profile.get("issuer", metadata.get("issuer", "")).rstrip("/")
        self.id_token_signing_algs = id_token_signing_algs(profile, metadata)

        self.jwks = None
        self._jwks_fetched_at = None

        self._load_client_secret()

    def _load_client_secret(self):
        logger.debug(f"Loading client secret from: {self.client_secret_file}")
        if os.path.exists(self.client_secret_file):
            with open(self.client_secret_file) as f:
                client = json.load(f)
                native_client_id = client.get("native_client_id")
                if self.native_client and native_client_id:
                    self.client_id = client["native_client_id"]
                    self.client_secret = None
                else:
                    self.client_id = client["client_id"]
                    self.client_secret = client["client_secret"]
        else:
            raise ValueError(f"Client secret file does not exist: {self.client_secret_file}")

    @staticmethod
    def _fetch_discovery_metadata(url, timeout=DEFAULT_IDP_HTTP_TIMEOUT):
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        return response.json()

    def _jwks_expired(self, ttl=JWKS_TTL):
        return not self._jwks_fetched_at or (int(time.time()) - self._jwks_fetched_at > ttl)

    def _load_jwks(self, force=False):
        if not self.jwks_uri:
            raise ValueError("JWKs URI not configured for issuer")
        if force or not self.jwks or self._jwks_expired():
            logger.debug("Fetching new JWKs from: %s", self.jwks_uri)
            resp = requests.get(self.jwks_uri, timeout=self.http_timeout)
            resp.raise_for_status()
            self.jwks = KeySet.import_key_set(resp.json())
            self._jwks_fetched_at = int(time.time())
            for k in self.jwks.keys:
                key = k.as_dict(private=False)
                logger.debug(f"Loaded JWK kid={key.get('kid')}, alg={key.get('alg')}")

    def _decode_id_token(self, id_token):
        """Verify the ID token's signature with the IdP's JWK set. A token signed with a key
        the set does not have (the IdP rotated its keys) fetches the set again, at most once
        per JWKS_REFETCH_MIN_INTERVAL, and is verified once more."""
        self._load_jwks()
        try:
            return jwt.decode(id_token, self.jwks, algorithms=self.id_token_signing_algs)
        except InvalidKeyIdError:
            if int(time.time()) - (self._jwks_fetched_at or 0) < JWKS_REFETCH_MIN_INTERVAL:
                raise
            logger.info("ID token names a key not in the JWK set of %s; fetching the set again", self.issuer)
            self._load_jwks(force=True)
            return jwt.decode(id_token, self.jwks, algorithms=self.id_token_signing_algs)

    def create_authorization_url(self, use_pkce, request_offline_access_scope=False, **kwargs):
        """
        Builds the /authorize URL.  If use_pkce=True, Authlib will
        auto-generate a code_verifier & code_challenge.
        Returns (url, state, code_verifier).
        """
        extra = kwargs or {}
        scope = self.scope + " offline_access" \
            if request_offline_access_scope and "offline_access" not in self.scope else None
        session = self.get_oauth_session(
            code_challenge_method='S256' if use_pkce else None,
            scope=scope
        )
        code_verifier = token_urlsafe(64) if use_pkce else None
        url, state = session.create_authorization_url(
            self.authorize_url,
            **{"code_verifier": code_verifier} if code_verifier else {},
            **extra
        )
        return url, state, code_verifier

    def get_oauth_session(self,
                          scope=None,
                          redirect_uri=None,
                          token=None,
                          code_challenge_method=None):
        return OAuth2Session(
            client_id=self.client_id,
            client_secret=self.client_secret,
            scope=scope or self.scope,
            redirect_uri=redirect_uri or self.redirect_uri,
            token=token,
            code_challenge_method=code_challenge_method
        )

    def exchange_code_for_tokens(self, code, redirect_uri, code_verifier):
        client = self.get_oauth_session()
        try:
            token = client.fetch_token(
                url=self.token_url,
                grant_type="authorization_code",
                code=code,
                redirect_uri=redirect_uri or self.redirect_uri,
                **({"code_verifier": code_verifier} if code_verifier else {})
            )
            return token
        except Exception as e:
            logger.exception("Token exchange failed")
            raise

    def refresh_access_token(self, refresh_token):
        client = self.get_oauth_session(token={"refresh_token": refresh_token})
        try:
            return client.refresh_token(
                url=self.token_url,
                refresh_token=refresh_token,
                scope=None,
                timeout=self.http_timeout
            )
        except Exception as e:
            logger.exception("Token refresh failed")
            raise

    def fetch_userinfo(self, access_token):
        headers = {"Authorization": f"Bearer {access_token}"}
        try:
            resp = requests.get(self.userinfo_url, headers=headers)
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logger.exception("Userinfo fetch failed")
            raise

    def fetch_dependent_tokens(self, access_token, grant_type, scope=None, access_type=None):
        client = self.get_oauth_session()
        try:
            token = client.fetch_token(url=self.token_url,
                                       token=access_token,
                                       scope=scope,
                                       grant_type=grant_type,
                                       access_type=access_type,
                                       timeout=self.http_timeout)
            return token
        except Exception as e:
            logger.exception("Dependent token fetch failed")
            raise

    def validate_id_token(self, id_token, nonce=None):
        """Verify an ID token and return its claims: the signature, with one of
        id_token_signing_algs and the IdP's published keys; iss is the issuer; aud is, or
        includes, this client; sub, exp and iat are present; exp and iat hold, allowing
        ID_TOKEN_LEEWAY seconds of clock skew; and, when a nonce was sent, the token
        carries the same nonce. Raises a joserfc error otherwise."""
        token = self._decode_id_token(id_token)
        options = {
            "sub": {"essential": True},
            "iss": {"essential": True, "value": self.issuer},
            "aud": {"essential": True, "value": self.client_id},
            "exp": {"essential": True},
            "iat": {"essential": True},
        }
        if nonce:
            # essential: joserfc checks a claim's value only when the claim is present
            options["nonce"] = {"essential": True, "value": nonce}
        logger.debug(f"Validating ID token claims: {_claims_summary(token.claims)}")
        JWTClaimsRegistry(leeway=ID_TOKEN_LEEWAY, **options).validate(token.claims)
        return dict(token.claims)

    def revoke_token(self, scope: str, token: str, token_type_hint: str = "access_token") -> bool:
        """
        Revoke an access or refresh token at the provider's revocation endpoint.
        Returns True on HTTP 200, False otherwise.
        """
        if not self.revocation_url:
            raise NotImplementedError("Revocation endpoint not configured for this client")

        # build a session that can do client_secret_basic if we have a secret
        client = self.get_oauth_session()
        try:
            resp = client.revoke_token(
                url=self.revocation_url,
                token=token,
                token_type_hint=token_type_hint,
                timeout=self.http_timeout,
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning(f"Token revocation failed for scope {scope} with token_type_hint={token_type_hint}: {e}")
            return False

    def introspect_token(self, token, token_type_hint="access_token", **kwargs):
        if not self.introspect_url:
            raise NotImplementedError("Introspection not configured for this client")

        # build a session that can do client_secret_basic if we have a secret
        client = self.get_oauth_session()
        try:
            resp = client.introspect_token(self.introspect_url,
                                           token=token,
                                           token_type_hint=token_type_hint,
                                           **kwargs)
            return resp.json()
        except Exception as e:
            logger.exception(f"Token introspection failed: token_type_hint={token_type_hint}")
            raise

    def validate_access_token(self, access_token, required_audience=None, **kwargs):
        """
        Validate an access token using introspection and basic metadata checks.

        Args:
            access_token (str): The access token to validate.
            required_audience (str or list[str], optional): Expected audience(s).

        Returns:
            dict: Validated claims from the token.

        Raises:
            ValueError: If the token is invalid or missing required fields.
        """
        introspect_url = self.introspect_url
        if not introspect_url:
            raise NotImplementedError("Introspection not configured for this client")

        try:
            claims = self.introspect_token(access_token, **kwargs)
        except Exception as e:
            raise ValueError(f"Token introspection failed: {e}") from e

        if not claims.get("active"):
            raise ValueError("Inactive or expired access token")

        now = int(time.time())
        exp = claims.get("exp")
        iat = claims.get("iat")
        nbf = claims.get("nbf", iat)

        if exp and now >= exp:
            raise ValueError("Access token expired")
        if nbf and now < nbf:
            raise ValueError("Access token not yet valid")
        if iat and now < iat:
            logger.warning("Token issued in the future — check client/server clock skew")

        # Validate audience
        aud = claims.get("aud")
        if required_audience:
            required = [required_audience] if isinstance(required_audience, str) else required_audience
            if isinstance(aud, str):
                aud = [aud]
            if not set(aud or []) & set(required):
                raise ValueError(f"Access token audience mismatch: expected {required}, got {aud}")

        # Validate issuer
        expected_iss = self.issuer
        actual_iss = claims.get("iss")
        if expected_iss and actual_iss and actual_iss.rstrip("/") != expected_iss.rstrip("/"):
            raise ValueError(f"Issuer mismatch: expected {expected_iss}, got {actual_iss}")

        logger.debug(f"Validated access token claims: {_claims_summary(claims)}")
        return dict(claims)
