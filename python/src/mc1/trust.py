"""Small fail-closed client for the proposed MC-1 Trust API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


class TrustError(Exception):
    """Transport, authentication, or malformed Trust API response."""


class AuthorizationDenied(TrustError):
    """The Trust API did not authorize an action."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = build_opener(_NoRedirect)


def _endpoint(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        raise ValueError("Trust API URL must use HTTPS (HTTP allowed only on loopback)")
    if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Invalid Trust API URL")
    return base_url.rstrip("/")


@dataclass(frozen=True)
class TrustClient:
    base_url: str
    token: str
    timeout: float = 10.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_url", _endpoint(self.base_url))
        if not self.token or any(c in self.token for c in "\r\n"):
            raise ValueError("An API token is required")
        if self.timeout <= 0:
            raise ValueError("Timeout must be positive")

    @classmethod
    def from_env(cls) -> TrustClient:
        return cls(os.environ["MC1_TRUST_API_URL"], os.environ["MC1_TRUST_API_TOKEN"])

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(
            self.base_url + path,
            data=body,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                result = json.load(response)
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
            raise TrustError("Trust API request failed") from exc
        if not isinstance(result, dict):
            raise TrustError("Trust API response must be an object")
        return result

    def agent(self, agent_id: str) -> dict:
        if not agent_id:
            raise ValueError("Agent identity is required")
        return self._request("GET", "/v1/trust/agents/" + quote(agent_id, safe=""))

    def verify(self, *, agent_id: str, action: str, resource: str, policy: str = "enterprise") -> dict:
        if not all((agent_id, action, resource, policy)):
            raise ValueError("Agent, action, resource, and policy are required")
        result = self._request("POST", "/v1/trust/verify", {
            "agent_id": agent_id, "action": action, "resource": resource, "policy": policy,
        })
        if result.get("authorized") is not True:
            raise AuthorizationDenied("Trust API did not authorize this action")
        if result.get("aats_status", "").upper() != "ACTIVE":
            raise AuthorizationDenied("Agent trust state is not ACTIVE")
        return result


@dataclass(frozen=True)
class Agent:
    identity: str
    policy: str
    client: TrustClient

    def trust_state(self) -> dict:
        return self.client.agent(self.identity)

    def require_authorized(self, *, action: str, resource: str) -> dict:
        return self.client.verify(agent_id=self.identity, action=action, resource=resource, policy=self.policy)
