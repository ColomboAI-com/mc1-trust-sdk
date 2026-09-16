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


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _text_list(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(_text(item) for item in value)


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
        Check("AATS-01 Agent identity", all(_text(identity.get(key)) for key in ("id", "version", "organization")), "Set stable identity, version, and organization"),
        Check("AATS-02 Human accountability", all(_text(identity.get(key)) for key in ("owner", "technical_owner", "escalation_authority")), "Assign owner, technical owner, and escalation authority"),
        Check("AATS-03 Authorization", _text_list(permission.get("scopes")) and _future_timestamp(permission.get("expires_at")) and permission.get("revocable") is True, "Scope and time-limit delegated authority with revocation"),
        Check("AATS-04 Least privilege", permission.get("unrestricted_shell") is False, "Limit shell scope"),
        Check("AATS-06 Data isolation", data.get("tenant_isolation") is True, "Provide tenant isolation evidence"),
        Check("AATS-08 Model governance", all(_text(model.get(key)) for key in ("name", "version")), "Record model and version"),
        Check("AATS-09 Provider governance", _text(provider.get("name")) and provider.get("approved") is True, "Authorize the named provider"),
        Check("AATS-11 Tool security", bool(tools) and all(t.get("verified") is True and _text(t.get("id")) for t in tools), "Declare and verify every tool and MCP server identity"),
        Check("AATS-13 Containment", permission.get("guard_enforced") is True, "Demonstrate runtime policy enforcement"),
        Check("AATS-17 Observability", monitoring.get("audit_events") is True, "Record auditable policy and action events"),
        Check("AATS-25 Continuous assurance", monitoring.get("continuous_assessment") is True, "Configure continuous reassessment"),
    ]
    return {
        "kind": "self-reported-readiness",
        "standard": "AATS v0.9 working draft",
        "score": round(sum(check.passed for check in checks) / len(checks) * 100),
        "passed": all(check.passed for check in checks),
        "evaluated_controls": len(checks),
        "standard_controls": 25,
        "checks": [check.__dict__ for check in checks],
        "note": "Subset result: 11 of 25 AATS domains are evaluated from self-declared static data. This does not confer certification or prove runtime enforcement.",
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
