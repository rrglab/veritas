from __future__ import annotations

import hashlib
import json

from veritas.effect_boundary import EffectBoundaryExecutionObservationV1


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def test_not_committed_accepts_canonical_reht_escalate() -> None:
    core = {
        "status": "NOT_COMMITTED",
        "action_digest": _digest({"action_id": "a1"}),
        "execution_context_hash": _digest({"state": "ready"}),
        "reht_decision": "ESCALATE",
        "clearance_ref": None,
        "permit_ref": None,
        "effect_name": "payment-adapter",
        "effect_result_digest": None,
        "reason": "higher assurance required",
        "created_at": "2026-09-27T07:55:00Z",
        "postconditions_verified": None,
        "authority_granted": False,
    }
    receipt = {"schema": "valo.reht.effect-boundary-observation.v1", "receipt_id": "sha256:" + _digest(core), **core}
    observation = EffectBoundaryExecutionObservationV1.verify(receipt)
    assert observation.payload["reht_decision"] == "ESCALATE"
