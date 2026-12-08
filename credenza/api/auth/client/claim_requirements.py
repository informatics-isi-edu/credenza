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
"""Per-client claim requirements (ADR-0002 Addendum A).

A client's `required_claims` maps claim names to the value, or the list of values, a
subject must have for that client to be issued a token. Any claim works: "groups",
"roles", "email", "iss", or a claim a realm's claim map or augmentation provider adds.

Matching, per claim name:
  - the claim is resolved from the session's userinfo through the realm's claim map;
  - a missing (or empty) claim never matches;
  - a claim value that is a list matches if any element matches;
  - an element that is an object with an "id" (a group or role entry) is compared by id;
  - a required list matches if any of its values is present (OR).
Several claim names must all match (AND).

These are the matching rules of the DERIVA MCP server's per-client rule, so a
requirement can move between the two unchanged.
"""
from typing import Any, Dict, List

from ...common.claim_mapper import ClaimMap, resolve_claim

# JSON scalars a required value may be. bool is listed before int because it is a
# subclass of int; a float has no use as an identifier, so it is refused.
_SCALAR_TYPES = (str, bool, int)


def _check_required_value(claim: str, value: Any) -> None:
    if isinstance(value, list):
        if not value:
            raise ValueError(f"required value for claim {claim!r} is an empty list, which no subject can match")
        for item in value:
            if isinstance(item, list):
                raise ValueError(f"required value for claim {claim!r} contains a nested list")
            _check_required_value(claim, item)
        return
    if not isinstance(value, _SCALAR_TYPES):
        raise ValueError(f"required value for claim {claim!r} must be a string, integer, boolean "
                         f"or a list of them, got {type(value).__name__}")
    if isinstance(value, str) and not value.strip():
        raise ValueError(f"required value for claim {claim!r} is an empty string")


def validate_required_claims(spec: Any, client_id: str) -> Dict[str, Any]:
    """Return a validated copy of a client's required_claims, or raise ValueError.

    None and {} mean no requirement and return {}.
    """
    if spec is None:
        return {}
    if not isinstance(spec, dict):
        raise ValueError(f"required_claims for client={client_id} must be an object, got {type(spec).__name__}")
    validated: Dict[str, Any] = {}
    for claim, value in spec.items():
        if not isinstance(claim, str) or not claim.strip():
            raise ValueError(f"required_claims for client={client_id} has an empty claim name")
        try:
            _check_required_value(claim, value)
        except ValueError as ex:
            raise ValueError(f"required_claims for client={client_id}: {ex}") from ex
        validated[claim] = list(value) if isinstance(value, list) else value
    return validated


def _claim_value(value: Any) -> Any:
    """A group or role entry ({"id": ..., "display_name": ...}) compares by its id."""
    if isinstance(value, dict) and "id" in value:
        return value["id"]
    return value


def _same(actual: Any, required: Any) -> bool:
    # Exact type match for bool, so True does not match a required 1 (or the reverse).
    if isinstance(actual, bool) or isinstance(required, bool):
        return isinstance(actual, bool) and isinstance(required, bool) and actual == required
    return actual == required


def unmet_claims(required_claims: Dict[str, Any], userinfo: Dict[str, Any], claim_map: ClaimMap) -> List[str]:
    """Return the names of the required claims userinfo does not satisfy, sorted.

    An empty list means the subject satisfies the requirement (as does an empty
    requirement).
    """
    unmet: List[str] = []
    for claim, required in (required_claims or {}).items():
        actual = resolve_claim(userinfo or {}, claim_map, claim, listify=True)
        if not actual:
            unmet.append(claim)
            continue
        accepted = required if isinstance(required, list) else [required]
        values = [_claim_value(v) for v in actual]
        if not any(_same(v, r) for v in values for r in accepted):
            unmet.append(claim)
    return sorted(unmet)
