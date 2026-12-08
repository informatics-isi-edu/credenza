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
"""credenza.env_config: the CREDENZA_* settings shared by the server and credenza-manage."""
import pytest

import credenza.env_config as env_config


@pytest.fixture
def dotenv_dir(tmp_path, monkeypatch):
    """Point the credenza.env search at tmp_path only, so no real host file is read."""
    first = tmp_path / "first.env"
    second = tmp_path / "second.env"
    monkeypatch.setattr(env_config, "dotenv_locations", lambda: [first, second])
    return first, second


def test_defaults_are_decoded(dotenv_dir):
    config = env_config.read_env_config(environ={})
    assert config["ENABLE_LEGACY_API"] is False
    assert config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] == 86400
    assert config["DEFAULT_REALM"] == "default"
    assert "CREDENZA_DEFAULT_REALM" not in config  # prefix stripped


def test_dotenv_then_environment(dotenv_dir):
    first, second = dotenv_dir
    second.write_text("CREDENZA_COOKIE_NAME=from_second\n")
    first.write_text("CREDENZA_ENABLE_LEGACY_API=true\nCREDENZA_MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS=172800\n")
    config = env_config.read_env_config(environ={})
    # only the first file found is read
    assert config["ENABLE_LEGACY_API"] is True
    assert config["MAX_ABSOLUTE_SESSION_LIFETIME_SECONDS"] == 172800
    assert "COOKIE_NAME" not in config
    # the environment overrides the file
    config = env_config.read_env_config(environ={"CREDENZA_ENABLE_LEGACY_API": "false"})
    assert config["ENABLE_LEGACY_API"] is False


def test_host_dependent_defaults(dotenv_dir):
    config = env_config.read_env_config(environ={"HOSTNAME": "h.example.org"})
    assert config["BASE_URL"] == "https://h.example.org/authn"
    config = env_config.read_env_config(environ={"HOSTNAME": "h", "CONTAINER_HOSTNAME": "c.example.org"})
    assert config["POST_LOGOUT_REDIRECT_URL"] == "https://c.example.org/"


@pytest.mark.parametrize("config, expected", [
    ({}, "credenza"),
    ({"ENABLE_LEGACY_API": True}, "webauthn"),
    ({"ENABLE_LEGACY_API": False}, "credenza"),
    ({"COOKIE_NAME": "site_session", "ENABLE_LEGACY_API": True}, "site_session"),
])
def test_cookie_name(config, expected):
    assert env_config.cookie_name(config) == expected


def test_decode_value():
    assert env_config.decode_value("1800") == 1800
    assert env_config.decode_value("[1, 2]") == [1, 2]
    assert env_config.decode_value("webauthn") == "webauthn"
    assert env_config.decode_value(None) is None
