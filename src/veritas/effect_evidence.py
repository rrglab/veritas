from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

_SCHEMA = "valo.effect-evidence-observation.v1"
_STAGES = (
    "DECIDED", "DELIVERED", "ENFORCED", "EXECUTION_OBSERVED",
    "EFFECT_OBSERVED", "RECONCILED",
)
_OUTCOMES = {"APPLIED", "REFUSED", "NO_EFFECT", "UNKNOWN"}
_PRE_EFFECT = frozenset(_STAGES[:4])
_FIELDS = frozenset({
    "schema", "record_digest", "evidence_id", "tenant_id", "action_ref", "decision_ref",
    "stage", "outcome", "evidence_refs", "observed_at",
    "prior_record_digest", "authority_granted",
})


class EffectEvidenceObservationError(ValueError):
    pass


def _digest(value: Mapping[str, Any]) -> str:
    raw = json.dumps(dict(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class EffectEvidenceObservationV1:
    payload: Mapping[str, Any]

    @classmethod
    def verify(cls, payload: Mapping[str, Any]) -> "EffectEvidenceObservationV1":
        data = dict(payload)
        if data.get("schema") != _SCHEMA:
            raise EffectEvidenceObservationError("unsupported effect evidence schema")
        if set(data) != _FIELDS:
            raise EffectEvidenceObservationError("invalid effect evidence fields")
        for name in ("evidence_id", "tenant_id", "action_ref", "decision_ref"):
            if not isinstance(data.get(name), str) or not data[name]:
                raise EffectEvidenceObservationError(f"{name} is required")
        if data.get("stage") not in _STAGES:
            raise EffectEvidenceObservationError("invalid effect evidence stage")
        if data.get("outcome") not in _OUTCOMES:
            raise EffectEvidenceObservationError("invalid effect outcome")
        if data["stage"] in _PRE_EFFECT and data["outcome"] != "UNKNOWN":
            raise EffectEvidenceObservationError("pre-effect observation cannot claim effect outcome")
        refs = data.get("evidence_refs")
        if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) or not ref for ref in refs) or len(set(refs)) != len(refs):
            raise EffectEvidenceObservationError("evidence_refs are required")
        if data.get("authority_granted") is not False:
            raise EffectEvidenceObservationError("effect evidence cannot grant authority")
        try:
            parsed = datetime.fromisoformat(str(data["observed_at"]).replace("Z", "+00:00"))
        except (KeyError, ValueError) as exc:
            raise EffectEvidenceObservationError("observed_at must be ISO-8601") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise EffectEvidenceObservationError("observed_at must be timezone-aware")
        if data["observed_at"] != parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"):
            raise EffectEvidenceObservationError("observed_at must be canonical UTC")
        core = {key: value for key, value in data.items() if key != "record_digest"}
        if data.get("record_digest") != _digest(core):
            raise EffectEvidenceObservationError("effect evidence digest mismatch")
        prior = data.get("prior_record_digest")
        if prior is not None and (not isinstance(prior, str) or len(prior) != 71 or not prior.startswith("sha256:") or any(c not in "0123456789abcdef" for c in prior[7:])):
            raise EffectEvidenceObservationError("prior_record_digest is invalid")
        return cls(payload=dict(payload))

    @property
    def record_digest(self) -> str:
        return str(self.payload["record_digest"])

    @property
    def evidence_refs(self) -> tuple[str, ...]:
        return tuple(self.payload["evidence_refs"])

    @property
    def stage(self) -> str:
        return str(self.payload["stage"])

    @property
    def outcome(self) -> str:
        return str(self.payload["outcome"])


def verify_effect_evidence_transition(
    previous: EffectEvidenceObservationV1,
    current: EffectEvidenceObservationV1,
) -> None:
    if current.payload["tenant_id"] != previous.payload["tenant_id"]:
        raise EffectEvidenceObservationError("effect evidence tenant binding mismatch")
    if current.payload["action_ref"] != previous.payload["action_ref"]:
        raise EffectEvidenceObservationError("effect evidence action binding mismatch")
    if current.payload["decision_ref"] != previous.payload["decision_ref"]:
        raise EffectEvidenceObservationError("effect evidence decision binding mismatch")
    expected = _STAGES.index(previous.stage) + 1
    if expected >= len(_STAGES) or current.stage != _STAGES[expected]:
        raise EffectEvidenceObservationError("invalid effect evidence stage transition")
    if current.payload["prior_record_digest"] != previous.record_digest:
        raise EffectEvidenceObservationError("effect evidence prior digest mismatch")
    if previous.outcome == "UNKNOWN" and current.outcome != "UNKNOWN":
        if not set(current.evidence_refs).difference(previous.evidence_refs):
            raise EffectEvidenceObservationError("effect outcome resolution requires new evidence")
    elif previous.outcome != "UNKNOWN" and current.outcome not in {previous.outcome, "UNKNOWN"}:
        raise EffectEvidenceObservationError("effect outcome contradiction")


def verify_effect_evidence_chain(records: Sequence[EffectEvidenceObservationV1]) -> None:
    if not records or records[0].stage != "DECIDED" or records[0].payload["prior_record_digest"] is not None:
        raise EffectEvidenceObservationError("effect evidence chain must start at DECIDED")
    for previous, current in zip(records, records[1:]):
        verify_effect_evidence_transition(previous, current)


__all__ = [
    "EffectEvidenceObservationError",
    "EffectEvidenceObservationV1",
    "verify_effect_evidence_transition",
    "verify_effect_evidence_chain",
]
