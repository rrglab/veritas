"""Veritas receipt and evidence verification library."""

from veritas.contracts import (
    BoundaryNegativeEvidenceV1,
    CompletedEvidencePackageV1,
    FinalEvidenceBindingV1,
    GovernedWorkspaceLineageEvidenceV1,
    ObservationPackageV1,
    ObservedEventV1,
    StoredEvidenceReportV1,
)
from veritas.digest import CANONICALIZATION_ALGORITHM, canonical_digest, stable_json
from veritas.effect_boundary import (
    EffectBoundaryExecutionObservationV1,
    EffectBoundaryObservationError,
)
from veritas.effect_evidence import (
    EffectEvidenceObservationError,
    EffectEvidenceObservationV1,
    verify_effect_evidence_chain,
    verify_effect_evidence_transition,
)
from veritas.execution import (
    GatewayExecutionObservationError,
    GatewayExecutionObservationV1,
)
from veritas.execution_substrate import ConfidentialExecutionEvidenceV1
from veritas.receipts import (
    AccessibleReceiptArchiver,
    ReceiptArchiveError,
    ReceiptArchiveRecordV1,
    add_warranty_end,
    extract_receipt_fields,
)
from veritas.service import VeritasChainError, VeritasChainService
from veritas.signed_receipt import (
    AnchorSigner,
    BundleReport,
    Keyset,
    ReceiptSigner,
    SignedReceiptError,
    VerificationKey,
    build_bundle,
    receipt_digest,
    verify_anchor,
    verify_bundle,
    verify_chain,
    verify_receipt,
)
from veritas.worm import WORMIntegrityError, WORMLog

__version__ = "0.2.0"

__all__ = [
    "CANONICALIZATION_ALGORITHM",
    "AccessibleReceiptArchiver",
    "AnchorSigner",
    "BoundaryNegativeEvidenceV1",
    "BundleReport",
    "CompletedEvidencePackageV1",
    "ConfidentialExecutionEvidenceV1",
    "EffectBoundaryExecutionObservationV1",
    "EffectBoundaryObservationError",
    "EffectEvidenceObservationError",
    "EffectEvidenceObservationV1",
    "FinalEvidenceBindingV1",
    "GatewayExecutionObservationError",
    "GatewayExecutionObservationV1",
    "GovernedWorkspaceLineageEvidenceV1",
    "Keyset",
    "ObservationPackageV1",
    "ObservedEventV1",
    "ReceiptArchiveError",
    "ReceiptArchiveRecordV1",
    "ReceiptSigner",
    "SignedReceiptError",
    "StoredEvidenceReportV1",
    "VerificationKey",
    "VeritasChainError",
    "VeritasChainService",
    "WORMIntegrityError",
    "WORMLog",
    "add_warranty_end",
    "build_bundle",
    "canonical_digest",
    "extract_receipt_fields",
    "receipt_digest",
    "stable_json",
    "verify_anchor",
    "verify_bundle",
    "verify_chain",
    "verify_effect_evidence_chain",
    "verify_effect_evidence_transition",
    "verify_receipt",
]
