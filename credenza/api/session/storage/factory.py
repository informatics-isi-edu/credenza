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
"""Building the session store from Credenza's configuration.

Shared by the server (create_app) and credenza-manage's session commands, so both open
the same store, with the same backend, credentials and encryption, from the same
settings.
"""
import json
import logging
import os
from typing import Any, Mapping, Optional

from ...common.crypto import AESGCMCodec
from .backends.base import create_storage_backend
from .session_store import SessionStore

logger = logging.getLogger(__name__)

DEFAULT_ENCRYPTION_KEY_FILE = "secrets/encryption_key.json"


def load_serialized_kwargs(input_kwargs):
    """STORAGE_BACKEND_KWARGS as a dict: a dict as given, a JSON object string parsed,
    anything else (logged) as no arguments."""
    if not input_kwargs:
        return {}

    if isinstance(input_kwargs, dict):
        return input_kwargs

    try:
        parsed = json.loads(input_kwargs)
        if not isinstance(parsed, dict):
            logger.warning(f"Serialized kwargs should be a JSON object; got {type(parsed).__name__}; using empty dict")
            return {}
        return parsed
    except Exception as e:
        logger.warning(f"Invalid JSON in serialized kwargs={input_kwargs!r}; using empty dict: {e}")
        return {}


def resolve_encryption_key(config: Mapping[str, Any]) -> Optional[str]:
    """The session data encryption key, when ENCRYPT_SESSION_DATA is on: ENCRYPTION_KEY,
    else the encryption_key of ENCRYPTION_KEY_FILE. Deployments that keep their config files
    under version control cannot carry the key in credenza.env, so they leave
    ENCRYPTION_KEY unset and provision a secrets file out of band. Raises ValueError when
    encryption is on and neither supplies a key, so it never degrades to storing session
    data in the clear. Returns None when encryption is off."""
    if not config.get("ENCRYPT_SESSION_DATA", False):
        return None
    if config.get("ENCRYPTION_KEY"):
        return config["ENCRYPTION_KEY"]
    encryption_key_path = config.get("ENCRYPTION_KEY_FILE", DEFAULT_ENCRYPTION_KEY_FILE)
    if not os.path.exists(encryption_key_path):
        raise ValueError(f"ENCRYPT_SESSION_DATA is enabled but no encryption key is configured: "
                         f"set CREDENZA_ENCRYPTION_KEY or provide {encryption_key_path}")
    with open(encryption_key_path) as f:
        key = json.load(f).get("encryption_key")
    if not key:
        raise ValueError(f"Missing or empty encryption_key in encryption key file: {encryption_key_path}")
    logger.info(f"Loaded session data encryption key from: {encryption_key_path}")
    return key


def create_session_store(config: Mapping[str, Any], encryption_key: Optional[str] = None) -> SessionStore:
    """A SessionStore on the configured backend (STORAGE_BACKEND, STORAGE_BACKEND_URL,
    STORAGE_BACKEND_KWARGS), encrypting session data when ENCRYPT_SESSION_DATA is on, with
    encryption_key or else the key resolve_encryption_key() finds."""
    codec = None
    if config.get("ENCRYPT_SESSION_DATA", False):
        key = encryption_key or resolve_encryption_key(config)
        assert key is not None  # resolve_encryption_key raises rather than return None here
        codec = AESGCMCodec(key=key)
    backend = create_storage_backend(config.get("STORAGE_BACKEND", "memory"),
                                     url=config.get("STORAGE_BACKEND_URL"),
                                     **load_serialized_kwargs(config.get("STORAGE_BACKEND_KWARGS")))
    return SessionStore(backend, ttl=config.get("SESSION_TTL", 2100), crypto_codec=codec)
