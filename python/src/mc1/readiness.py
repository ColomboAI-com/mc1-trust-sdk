"""Local manifest checks. These are self-reported readiness checks, not assurance."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Check:
    control: str
    passed: bool
    detail: str


def _future_timestamp(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        expiry = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return expiry.tzinfo is not None and expiry > datetime.now(timezone.utc)
    except ValueError:
        return False


def assess(manifest: dict) -> dict:
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a JSON object")
    identity = manifest.get("identity") or {}
    permission = manifest.get("permissions") or {}
    data = manifest.get("data") or {}
    model = manifest.get("model") or {}
    provider = manifest.get("provider") or {}
    monitoring = manifest.get("monitoring") or {}
    tools = manifest.get("tools") or []
    if not all(isinstance(x, dict) for x in (identity, permission, data, model, provider, monitoring)) or not isinstance(tools, list) or any(not isinstance(t, dict) for t in tools):
        raise ValueError("Invalid manifest section types")
    checks = [
        Check("AATS-01 Agent identity", bool(identity.get("id") and identity.get("version") and identity.get("organization")), "Set stable identity, version, and organization"),
        Check("AATS-02 Human accountability", bool(identity.get("owner") and identity.get("technical_owner") and identity.get("escalation_authority")), "Assign owner, technical owner, and escalation authority"),
        Check("AATS-03 Authorization", bool(permission.get("scopes") and _future_timestamp(permission.get("expires_at")) and permission.get("revocable")), "Scope and time-limit delegated authority with revocation"),
        Check("AATS-04 Least privilege", permission.get("unrestricted_shell") is False, "Limit shell scope"),
        Check("AATS-06 Data isolation", data.get("tenant_isolation") is True, "Provide tenant isolation evidence"),
        Check("AATS-08 Model governance", bool(model.get("name") and model.get("version")), "Record model and version"),
        Check("AATS-09 Provider governance", bool(provider.get("name") and provider.get("approved") is True), "Authorize the named provider"),
        Check("AATS-11 Tool security", all(t.get("verified") is True and t.get("id") for t in tools), "Verify every tool and MCP server identity"),
        Check("AATS-13 Containment", permission.get("guard_enforced") is True, "Demonstrate runtime policy enforcement"),
        Check("AATS-17 Observability", monitoring.get("audit_events") is True, "Record auditable policy and action events"),
        Check("AATS-25 Continuous assurance", monitoring.get("continuous_assessment") is True, "Configure continuous reassessment"),
    ]
    return {
        "kind": "self-reported-readiness",
        "standard": "AATS v0.9 working draft",
        "score": round(sum(check.passed for check in checks) / len(checks) * 100),
        "passed": all(check.passed for check in checks),
        "checks": [check.__dict__ for check in checks],
        "note": "This static manifest check does not confer AATS certification or prove runtime enforcement.",
    }


TEMPLATE = {
    "identity": {"id": "agent_x", "organization": "example-org", "owner": "owner@example.com", "technical_owner": "engineer@example.com", "escalation_authority": "security@example.com", "version": "1.0.0"},
    "permissions": {"scopes": ["read:invoices"], "expires_at": "2026-12-31T00:00:00Z", "revocable": True, "unrestricted_shell": False, "guard_enforced": True},
    "data": {"tenant_isolation": True},
    "model": {"name": "example-model", "version": "1"},
    "provider": {"name": "example-provider", "approved": True},
    "tools": [{"id": "invoices-api", "verified": True}],
    "monitoring": {"audit_events": True, "continuous_assessment": True},
}
