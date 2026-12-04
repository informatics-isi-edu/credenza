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
import logging
from threading import Thread
from flask import Flask, jsonify, request, g
from requests import RequestException, ConnectionError, Timeout
from werkzeug.utils import import_string
from werkzeug.exceptions import HTTPException, BadGateway, ServiceUnavailable
from werkzeug.middleware.proxy_fix import ProxyFix
from .api.auth.client.adapters.adapter import list_adapters
from .api.auth.client.client_registry import load_client_registry
from .api.auth.oidc_client import OIDCClientFactory
from .api.session.storage.factory import create_session_store, resolve_encryption_key
from .api.common.claim_mapper import build_realm_claim_maps
from .api.common.util import check_client_scope_coverage, parse_session_max_lifetime
from .api.common.rate_limit import FixedWindowJitterLimiter
from .api.common.crypto import register_default_hashers
from .rest.helpers import (is_browser_client, get_request_id, set_auth_cache_headers, client_registry_stamp,
                           parse_reload_interval)
from .rest.session import session_blueprint
from .rest.login import login_blueprint
from .rest.device import device_blueprint
from .rest.discovery import discovery_blueprint
from .rest.token import token_blueprint
from .rest.introspect import introspect_blueprint
from .rest.metadata import metadata_blueprint
from .rest.authorize import authorize_blueprint
from .rest.consent import consent_blueprint
from .telemetry.audit.logger import init_audit_logger
from .telemetry.audit.attributes import build_realm_attribute_selectors
from .telemetry.metrics.prometheus import metrics_blueprint
from .refresh.refresh_worker import run_refresh_worker
from .env_config import read_env_config, cookie_name

logger = logging.getLogger("credenza")


def load_config(app):
    """
    Load app.config with CREDENZA_* env vars from a .env file if present, os.environ, and
    fall back to sane defaults for any keys still unset.
    Hostname for URLs is taken from CONTAINER_HOSTNAME or system hostname.
    """
    # defaults, then the first credenza.env found, then os.environ (see env_config.py,
    # which credenza-manage shares so it sees the same settings)
    app.config.update(read_env_config())
    app.config["COOKIE_NAME"] = cookie_name(app.config)

    # Load JSON realm config
    oidc_config_path = app.config.get("OIDC_IDP_PROFILES_FILE", "config/oidc_idp_profiles.json")
    if os.path.exists(oidc_config_path):
        with open(oidc_config_path) as f:
            app.config["OIDC_IDP_PROFILES"] = json.load(f)
    else:
        app.config["OIDC_IDP_PROFILES"] = {}

    # Optional client registry (OAuth2/RS/M2M) config
    logger.debug(f"Registered client authentication adapters: {set(list_adapters().keys())}")
    client_registry_path = app.config.get("CLIENT_REGISTRY_FILE", "config/client_registry.json")
    # stamp first: if the file changes while it loads, the next reload check picks it up
    app.config["_CLIENT_REGISTRY_STAMP"] = client_registry_stamp(client_registry_path)
    app.config["CLIENT_REGISTRY"] = load_client_registry(client_registry_path)
    app.config["CLIENT_REGISTRY_RELOAD_INTERVAL"] = parse_reload_interval(
        app.config.get("CLIENT_REGISTRY_RELOAD_INTERVAL"))
    if app.config["CLIENT_REGISTRY_RELOAD_INTERVAL"]:
        logger.info(f"Client registry reload enabled: checking {client_registry_path} "
                    f"every {app.config['CLIENT_REGISTRY_RELOAD_INTERVAL']:g} s")

    _default_realm = app.config.get("DEFAULT_REALM")
    if _default_realm:
        _realm_profile = app.config["OIDC_IDP_PROFILES"].get(_default_realm, {})
        _issuable = _realm_profile.get("issuable_scopes")
        if _issuable is not None:
            check_client_scope_coverage(_issuable, app.config["CLIENT_REGISTRY"].clients)

    # Optional global consent labels (scope and resource URI display names for the consent page)
    consent_labels_path = app.config.get("CONSENT_LABELS_FILE", "config/consent_labels.json")
    if os.path.exists(consent_labels_path):
        with open(consent_labels_path) as f:
            app.config["CONSENT_LABELS"] = json.load(f)
    else:
        app.config["CONSENT_LABELS"] = {}

    # Optional trusted issuers
    trusted_path = app.config.get("TRUSTED_ISSUERS_FILE", "config/oidc_idp_trusted_issuers.json")
    if os.path.exists(trusted_path):
        with open(trusted_path) as f:
            app.config["TRUSTED_ISSUERS"] = json.load(f)
    else:
        app.config["TRUSTED_ISSUERS"] = []

    # Resolve the session data encryption key (environment, else a key file provisioned out of
    # band); fails startup when encryption is on and there is no key
    if app.config.get("ENCRYPT_SESSION_DATA", False):
        app.config["ENCRYPTION_KEY"] = resolve_encryption_key(app.config)

    # Load the claim map
    app.config["IDP_CLAIM_MAPS"] = build_realm_claim_maps(app.config.get("OIDC_IDP_PROFILES"))

    # Create session augmentation provider map
    provider_map = {}
    default_provider = "credenza.api.session.augmentation.base_provider:DefaultSessionAugmentationProvider"
    for realm, prof in app.config["OIDC_IDP_PROFILES"].items():
        cls_path = prof.get("session_augmentation_provider")
        if not cls_path:
            cls_path = default_provider
        provider_map[realm] = import_string(cls_path)(realm)
    app.config["SESSION_AUGMENTATION_PROVIDERS"] = provider_map

    # Per-realm audit attribute selectors (ADR-0012); a malformed block fails startup
    app.config["AUDIT_ATTRIBUTE_SELECTORS"] = build_realm_attribute_selectors(app.config["OIDC_IDP_PROFILES"])

    # Per-realm session lifetime caps; a malformed block fails startup
    app.config["SESSION_MAX_LIFETIMES"] = parse_session_max_lifetime(app.config["OIDC_IDP_PROFILES"])

    # Load secrets hashers
    register_default_hashers()

def init_logging(app):
    """Configure the credenza app logger.

    Uses syslog (LOCAL1) when CREDENZA_APP_USE_SYSLOG is true and /dev/log is
    accessible. Falls back to a stderr StreamHandler when syslog is disabled or
    unavailable (local dev, Docker without rsyslog). Never adds both: that would
    duplicate every log line when mod_wsgi also forwards stderr to syslog.

    Idempotent: existing handlers are dropped first. create_app() can run more than
    once in a process -- mod_wsgi retries a failed script import on every request --
    and without this each attempt adds another handler, multiplying every subsequent
    line and burying the traceback that caused the retry.
    """
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    syslog_active = False
    if app.config.get("APP_USE_SYSLOG", True):
        syslog_socket = "/dev/log"
        if os.path.exists(syslog_socket) and os.access(syslog_socket, os.W_OK):
            from logging.handlers import SysLogHandler

            try:
                sh = SysLogHandler(address=syslog_socket, facility=SysLogHandler.LOG_LOCAL1)
                sh.ident = "credenza: "
                sh.setFormatter(
                    logging.Formatter("[%(process)d:%(threadName)s] [%(levelname)s] [%(name)s] - %(message)s"))
                logger.addHandler(sh)
                syslog_active = True
            except Exception:
                pass

    if not syslog_active:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(process)d:%(threadName)s] [%(levelname)s] [%(name)s] - %(message)s"))
        logger.addHandler(stream_handler)

    logger.propagate = False
    logger.setLevel(logging.DEBUG if app.config.get("CREDENZA_DEBUG", app.config.get("DEBUG", False)) else logging.INFO)

def create_app():
    app = Flask(__name__)

    @app.errorhandler(HTTPException)
    def handle_http_exception(e):
        response = e.get_response()
        if is_browser_client(request):
            return response
        response.data = jsonify({
            "error": e.name.lower().replace(" ", "_"),
            "code": e.code,
            "message": e.description,
        }).data
        response.content_type = "application/json"
        return response

    @app.errorhandler(RequestException)
    def handle_requests_exc(e):
        try:
            logger.error(f"Unhandled exception during external HTTP request: {e}")
            msg = "Upstream request %s. Check service log for additional details."
            if isinstance(e, (Timeout, ConnectionError)):
                raise ServiceUnavailable(description=msg % "incomplete") from e
            raise BadGateway(description=msg % "failed") from e
        except HTTPException as he:
            return handle_http_exception(he)

    @app.after_request
    def apply_secure_headers(response):
        has_cookie = app.config["COOKIE_NAME"] in request.cookies
        has_auth = "Authorization" in request.headers
        return set_auth_cache_headers(response, has_cookie, has_auth)

    @app.after_request
    def add_rid(resp):
        rid = getattr(g, "rid", None) or get_request_id(request.headers)
        resp.headers.setdefault("X-Request-Id", rid)
        return resp

    # Bootstrap app
    app.config.from_prefixed_env(prefix="CREDENZA")
    init_logging(app)
    load_config(app)
    # if logger.isEnabledFor(logging.DEBUG):
    #     logger.debug(f"Config loaded: {app.config}")

    if app.config.get("ENABLE_PROXYFIX", False):
        # Default: one proxy hop (Reverse Proxy -> Credenza)
        proxy_depth = app.config.get("PROXYFIX_DEPTH", 1)
        logger.info(f"Enabling ProxyFix with depth {proxy_depth}")
        app.wsgi_app = ProxyFix(app.wsgi_app,
                                x_for=proxy_depth,
                                x_proto=proxy_depth,
                                x_host=proxy_depth,
                                x_port=proxy_depth)

    init_audit_logger(use_syslog=app.config.get("AUDIT_USE_SYSLOG", True))
    app.config["OIDC_CLIENT_FACTORY"] = OIDCClientFactory(app.config["OIDC_IDP_PROFILES"])

    # The session store: backend and encryption from the configuration, built the same way
    # credenza-manage builds it. load_config() has already resolved the key, and failed startup
    # when encryption is on without one, so session data is never silently stored in the clear.
    app.config["SESSION_STORE"] = create_session_store(app.config, app.config.get("ENCRYPTION_KEY"))
    app.config["CRYPTO_CODEC"] = app.config["SESSION_STORE"].crypto_codec
    logger.debug(f"Encrypt session store data: {app.config.get('ENCRYPT_SESSION_DATA', False)}")

    # Register REST API blueprints
    app.register_blueprint(session_blueprint)
    app.register_blueprint(login_blueprint)
    app.register_blueprint(device_blueprint)
    app.register_blueprint(token_blueprint)
    app.register_blueprint(introspect_blueprint)
    app.register_blueprint(metadata_blueprint)
    app.register_blueprint(authorize_blueprint)
    app.register_blueprint(consent_blueprint)
    app.register_blueprint(metrics_blueprint)
    if app.config.get("ENABLE_LEGACY_API", False):
        app.register_blueprint(discovery_blueprint)

    if app.config.get("ENABLE_HEALTH_CHECK", True):
        enable_healthcheck(app)

    app.extensions["rate_limits"] = {
        "10_per_min": FixedWindowJitterLimiter(limit=10, window_sec=60),
        "30_per_min": FixedWindowJitterLimiter(limit=30, window_sec=60),
        "60_per_min": FixedWindowJitterLimiter(limit=60, window_sec=60),
    }

    return app

def enable_healthcheck(app):
    """Health check endpoint for load balancers or other orchestration"""
    @app.route('/health')
    def health_check():
        return jsonify({"status": "healthy", "service": "credenza"}), 200

def start_refresh_worker(app):
    def refresh_worker():
        with app.app_context():
            logger.info("Starting background refresh worker")
            run_refresh_worker(app)

    # ensure we only start it once per process
    if app.config.get("ENABLE_REFRESH_WORKER", False) and not getattr(app, "_refresh_thread_started", False):
        Thread(target=refresh_worker, daemon=True).start()
        app._refresh_thread_started = True


if __name__ == "__main__":
    application = create_app()
    start_refresh_worker(application)
    port = application.config.get("SERVER_PORT", 8999)
    application.run(host="0.0.0.0", port=port)
