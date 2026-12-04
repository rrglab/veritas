from __future__ import annotations

import hashlib
import json

import pytest

from veritas.effect_evidence import (
    EffectEvidenceObservationError,
    EffectEvidenceObservationV1,
    verify_effect_evidence_transition,
    verify_effect_evidence_chain,
)


def _digest(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _record(stage: str, *, outcome: str = "UNKNOWN", refs=("source:1",), prior=None):
    core = {
        "evidence_id": f"evidence:{stage.lower()}",
        "tenant_id": "tenant:1",
        "action_ref": "action:1",
        "decision_ref": "decision:1",
        "stage": stage,
        "outcome": outcome,
        "evidence_refs": list(refs),
        "observed_at": "2026-09-27T06:00:00Z",
        "prior_record_digest": prior.record_digest if prior else None,
        "authority_granted": False,
    }
    payload = {
        "schema": "valo.effect-evidence-observation.v1",
        "record_digest": _digest({"schema": "valo.effect-evidence-observation.v1", **core}),
        **core,
    }
    return EffectEvidenceObservationV1.verify(payload)


def test_pre_effect_observation_cannot_claim_applied():
    with pytest.raises(EffectEvidenceObservationError, match="pre-effect"):
        _record("ENFORCED", outcome="APPLIED")


def test_unknown_resolution_requires_new_evidence():
    previous = _record("EFFECT_OBSERVED")
    current = _record("RECONCILED", outcome="APPLIED", refs=previous.evidence_refs, prior=previous)
    with pytest.raises(EffectEvidenceObservationError, match="new evidence"):
        verify_effect_evidence_transition(previous, current)


def test_tenant_identity_cannot_change_between_records():
    previous = _record("DECIDED")
    current = _record("DELIVERED", prior=previous)
    tampered = dict(current.payload, tenant_id="tenant:other")
    core = {key: value for key, value in tampered.items() if key != "record_digest"}
    tampered["record_digest"] = _digest(core)
    with pytest.raises(EffectEvidenceObservationError, match="tenant binding"):
        verify_effect_evidence_transition(previous, EffectEvidenceObservationV1.verify(tampered))


def test_chain_must_start_at_decided():
    with pytest.raises(EffectEvidenceObservationError, match="start at DECIDED"):
        verify_effect_evidence_chain((_record("EFFECT_OBSERVED"),))
