"""Tenant-isolation verification helpers."""

from __future__ import annotations

from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_tenant_isolation
from apex.models.findings import FindingState, TenantEvidenceModel


def verify_tenant_isolation(
    owner_status: int,
    test_statuses: list[int],
    tenant_evidence: TenantEvidenceModel,
    diff: DiffResult | None,
    actor_tenant: str | None,
    owner_tenant: str | None,
) -> tuple[FindingState, str]:
    """Evaluate whether a cross-tenant replay is an evidenced tenant-isolation finding.

    ``body_accessed`` mirrors the BOLA rule, with one tenant-specific
    extension: a successful response that demonstrably carries another
    tenant's field values is itself accessed evidence, even when its
    representation differs from the owner's — the leak lives in the
    tenant fields, not in body equality with the owner.
    """
    body_accessed = bool(
        diff and (diff.structure_equal or diff.shared_sensitive or diff.body_equal)
    ) or bool(tenant_evidence.foreign_values)
    return classify_tenant_isolation(
        owner_status=owner_status,
        test_statuses=test_statuses,
        body_accessed=body_accessed,
        body_matches_owner=bool(diff and diff.body_equal),
        tenant_evidence=tenant_evidence,
        actor_tenant=actor_tenant,
        owner_tenant=owner_tenant,
    )
