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
"""Per-client claim requirements (ADR-0002 Addendum A): validation, matching, registry load."""
import json

import pytest

from credenza.api.auth.client.claim_requirements import validate_required_claims, unmet_claims
from credenza.api.auth.client.client_registry import ClientRecord, load_client_registry
from credenza.api.common.claim_mapper import DEFAULT_CLAIM_MAP, IDP_PRESETS, _merge_claim_maps

GROUP = "https://auth.example.org/group-a"
OTHER_GROUP = "https://auth.example.org/group-b"


# validation

@pytest.mark.parametrize("spec", [None, {}])
def test_validate_empty_means_no_requirement(spec):
    assert validate_required_claims(spec, "c") == {}


def test_validate_accepts_any_claim_name_and_scalar_types():
    spec = {"groups": [GROUP], "roles": "admin", "email_verified": True, "level": 2}
    assert validate_required_claims(spec, "c") == spec


@pytest.mark.parametrize("spec, message", [
    (["groups"], "must be an object"),
    ({"": ["x"]}, "empty claim name"),
    ({"  ": ["x"]}, "empty claim name"),
    ({"groups": []}, "empty list"),
    ({"groups": [["x"]]}, "nested list"),
    ({"groups": {"id": "x"}}, "must be a string"),
    ({"groups": [None]}, "must be a string"),
    ({"level": 1.5}, "must be a string"),
    ({"groups": ""}, "empty string"),
    ({"groups": [GROUP, " "]}, "empty string"),
])
def test_validate_rejects_malformed(spec, message):
    with pytest.raises(ValueError, match=message):
        validate_required_claims(spec, "c")


def test_validate_copies_lists():
    required = [GROUP]
    validated = validate_required_claims({"groups": required}, "c")
    required.append(OTHER_GROUP)
    assert validated == {"groups": [GROUP]}


# matching

def test_group_entries_compare_by_id():
    userinfo = {"groups": [{"id": GROUP, "display_name": "Group A"}]}
    assert unmet_claims({"groups": [GROUP]}, userinfo, DEFAULT_CLAIM_MAP) == []


def test_any_one_required_value_suffices():
    userinfo = {"groups": [{"id": OTHER_GROUP}]}
    assert unmet_claims({"groups": [GROUP, OTHER_GROUP]}, userinfo, DEFAULT_CLAIM_MAP) == []


def test_wrong_group_is_unmet():
    userinfo = {"groups": [{"id": OTHER_GROUP}]}
    assert unmet_claims({"groups": [GROUP]}, userinfo, DEFAULT_CLAIM_MAP) == ["groups"]


def test_roles_as_plain_strings():
    userinfo = {"roles": ["reader", "curator"]}
    assert unmet_claims({"roles": "curator"}, userinfo, DEFAULT_CLAIM_MAP) == []
    assert unmet_claims({"roles": ["admin"]}, userinfo, DEFAULT_CLAIM_MAP) == ["roles"]


def test_role_entries_compare_by_id():
    userinfo = {"roles": [{"id": "urn:role:curator", "display_name": "Curator"}]}
    assert unmet_claims({"roles": ["urn:role:curator"]}, userinfo, DEFAULT_CLAIM_MAP) == []


def test_claim_resolved_through_realm_claim_map():
    # Keycloak puts roles under realm_access.roles; the claim map resolves them.
    claim_map = _merge_claim_maps(DEFAULT_CLAIM_MAP, IDP_PRESETS["keycloak"])
    userinfo = {"realm_access": {"roles": ["curator"]}}
    assert unmet_claims({"roles": ["curator"]}, userinfo, claim_map) == []


def test_claim_not_in_claim_map_resolves_from_userinfo():
    userinfo = {"department": "biology"}
    assert unmet_claims({"department": "biology"}, userinfo, DEFAULT_CLAIM_MAP) == []


def test_scalar_claim_exact_match():
    assert unmet_claims({"email": "a@example.org"}, {"email": "a@example.org"}, DEFAULT_CLAIM_MAP) == []
    assert unmet_claims({"email": "a@example.org"}, {"email": "b@example.org"}, DEFAULT_CLAIM_MAP) == ["email"]


@pytest.mark.parametrize("userinfo", [{}, {"groups": []}, {"groups": None}, {"groups": ""}])
def test_missing_or_empty_claim_never_matches(userinfo):
    assert unmet_claims({"groups": [GROUP]}, userinfo, DEFAULT_CLAIM_MAP) == ["groups"]


def test_all_claims_must_match():
    required = {"groups": [GROUP], "roles": ["curator"]}
    both = {"groups": [{"id": GROUP}], "roles": ["curator"]}
    groups_only = {"groups": [{"id": GROUP}], "roles": ["reader"]}
    assert unmet_claims(required, both, DEFAULT_CLAIM_MAP) == []
    assert unmet_claims(required, groups_only, DEFAULT_CLAIM_MAP) == ["roles"]
    assert unmet_claims(required, {}, DEFAULT_CLAIM_MAP) == ["groups", "roles"]


def test_boolean_does_not_match_integer():
    assert unmet_claims({"flag": True}, {"flag": 1}, DEFAULT_CLAIM_MAP) == ["flag"]
    assert unmet_claims({"flag": 1}, {"flag": True}, DEFAULT_CLAIM_MAP) == ["flag"]
    assert unmet_claims({"flag": True}, {"flag": True}, DEFAULT_CLAIM_MAP) == []


def test_no_requirement_is_always_met():
    assert unmet_claims({}, {}, DEFAULT_CLAIM_MAP) == []


# ClientRecord and registry load

def test_client_record_defaults_have_no_requirement():
    rec = ClientRecord(client_id="c")
    assert rec.required_claims == {}
    assert rec.denied_message == ""


def test_client_record_rejects_bad_requirement():
    with pytest.raises(ValueError, match="required_claims"):
        ClientRecord(client_id="c", required_claims={"groups": []})


def test_client_record_rejects_non_string_denied_message():
    with pytest.raises(ValueError, match="denied_message"):
        ClientRecord(client_id="c", denied_message=["no"])


def _write_registry(tmp_path, entry):
    path = tmp_path / "client_registry.json"
    path.write_text(json.dumps({"version": "1", "clients": {"c": entry}}))
    return str(path)


def test_registry_loads_requirement_and_message(tmp_path):
    path = _write_registry(tmp_path, {
        "public": True,
        "allowed_grant_types": ["authorization_code"],
        "required_claims": {"groups": [GROUP], "roles": "curator"},
        "denied_message": "Ask the project administrators for access.",
    })
    rec = load_client_registry(path, missing_ok=False).get("c")
    assert rec.required_claims == {"groups": [GROUP], "roles": "curator"}
    assert rec.denied_message == "Ask the project administrators for access."


def test_registry_requirement_changes_fingerprint(tmp_path):
    base = {"public": True, "allowed_grant_types": ["authorization_code"]}
    fp_without = load_client_registry(_write_registry(tmp_path, base), missing_ok=False).get("c").fingerprint
    with_req = dict(base, required_claims={"groups": [GROUP]})
    fp_with = load_client_registry(_write_registry(tmp_path, with_req), missing_ok=False).get("c").fingerprint
    assert fp_without != fp_with


@pytest.mark.parametrize("value", [[], "groups", {"groups": []}])
def test_registry_refuses_malformed_requirement(tmp_path, value):
    path = _write_registry(tmp_path, {"public": True, "allowed_grant_types": ["authorization_code"],
                                      "required_claims": value})
    with pytest.raises(Exception, match="required_claims"):
        load_client_registry(path, missing_ok=False)
