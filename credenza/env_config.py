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
"""Credenza's CREDENZA_* configuration, as the server reads it.

Shared by the server (load_config() in app.py) and credenza-manage, so the tool sees
the same settings as the server it manages: the defaults, the first credenza.env file
found, and the process environment over both. Kept free of Flask and the rest of the
server, so the tool can import it cheaply.
"""
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from dotenv import dotenv_values

logger = logging.getLogger(__name__)

ENV_PREFIX = "CREDENZA_"

# defaults for unconfigured variables
ENV_DEFAULTS = {
    "CREDENZA_DEFAULT_REALM": "default",
    "CREDENZA_ENABLE_PKCE": "true",
    "CREDENZA_LOOPBACK_REDIRECT_ANY_PORT": "true",
    "CREDENZA_ENABLE_LEGACY_API": "false",
    "CREDENZA_ENABLE_REFRESH_WORKER": "true",
    "CREDENZA_ENCRYPT_SESSION_DATA": "false",
    "CREDENZA_STORAGE_BACKEND": "memory",
    "CREDENZA_AUDIT_USE_SYSLOG": "true",
    "CREDENZA_AUDIT_INCLUDE_PII": "true",
    "CREDENZA_APP_USE_SYSLOG": "true",
    "CREDENZA_LEGACY_DEFAULT_RESOURCE": "urn:deriva:rest:service:all",
    "CREDENZA_DERIVED_SESSION_MAX_TTL": "1800",
    "CREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS": "86400",
    "CREDENZA_LEGACY_DEVICE_REFRESH_ON_USE": "false",
    "CREDENZA_LONG_ABSOLUTE_LIFETIME_AUDIT_THRESHOLD_SECONDS": "1209600",
}

DEFAULT_COOKIE_NAME = "credenza"
LEGACY_COOKIE_NAME = "webauthn"


def dotenv_locations() -> List[Path]:
    """The credenza.env files the server reads, in order; the first that exists wins.

    Relative paths are resolved against the current directory (the mod_wsgi daemon's
    home in a deployment).
    """
    return [
        Path("/etc/credenza/credenza.env"),
        Path.home() / "credenza.env",
        Path("./config/credenza.env"),
        Path("./credenza.env"),
    ]


def decode_value(value: Any) -> Any:
    """Decode a configuration value: JSON when it parses ("true", "1800", "[...]"),
    else the string itself."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def read_env_config(environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Return the CREDENZA_* configuration, keyed without the prefix and decoded.

    Precedence, lowest first: ENV_DEFAULTS, the first credenza.env found in
    dotenv_locations(), then the environment (os.environ unless given). The defaults
    that depend on the host (BASE_URL, POST_LOGOUT_REDIRECT_URL) are filled in from
    CONTAINER_HOSTNAME or HOSTNAME.
    """
    env_config: Dict[str, Any] = dict(ENV_DEFAULTS)
    for fn in dotenv_locations():
        if fn.is_file():
            env_config.update(dotenv_values(dotenv_path=str(fn)))
            logger.info(f"Loaded dotenv configuration file from: {fn}")
            break
    env_config.update((os.environ if environ is None else environ).items())

    host = env_config.get("CONTAINER_HOSTNAME", env_config.get("HOSTNAME"))
    env_config.setdefault("CREDENZA_BASE_URL", f"https://{host}/authn")
    env_config.setdefault("CREDENZA_POST_LOGOUT_REDIRECT_URL", f"https://{host}/")

    return {
        k[len(ENV_PREFIX):]: decode_value(v)
        for k, v in env_config.items()
        if k.startswith(ENV_PREFIX)
    }


def cookie_name(config: Mapping[str, Any]) -> str:
    """The session cookie name: COOKIE_NAME when set, else "webauthn" in legacy mode
    (ENABLE_LEGACY_API), else "credenza"."""
    if config.get("COOKIE_NAME"):
        return str(config["COOKIE_NAME"])
    return LEGACY_COOKIE_NAME if config.get("ENABLE_LEGACY_API", False) else DEFAULT_COOKIE_NAME
