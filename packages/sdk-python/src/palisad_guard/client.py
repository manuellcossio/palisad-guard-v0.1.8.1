from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from palisad_guard.exceptions import GuardBlockedError


@dataclass
class GuardResult:
    allowed: bool
    action: str
    reason: str
    risk_score: float = 0.0
    severity: str = "low"
    matched_rules: list[str] = field(default_factory=list)
    matched_shards: list[str] = field(default_factory=list)
    new_shard: dict[str, Any] | None = None

    @property
    def blocked(self) -> bool:
        return not self.allowed


class GuardClient:
    """Client for the Palisad Guard runtime agent."""

    def __init__(
        self,
        agent_url: str = "http://localhost:9090",
        session_id: str = "default",
        agent_id: str | None = None,
        timeout: float = 10.0,
        raise_on_block: bool = True,
    ):
        self.agent_url = agent_url.rstrip("/")
        self.session_id = session_id
        self.agent_id = agent_id
        self.timeout = timeout
        self.raise_on_block = raise_on_block
        self._client = httpx.Client(timeout=timeout)

    def invoke(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> GuardResult:
        """Evaluate a tool invocation through Palisad Guard."""
        payload = {
            "tool": tool,
            "args": args or {},
            "session_id": session_id or self.session_id,
        }
        if self.agent_id:
            payload["agent_id"] = self.agent_id

        response = self._client.post(
            f"{self.agent_url}/v1/invoke",
            json=payload,
        )

        data = response.json()
        result = GuardResult(
            allowed=data.get("allowed", False),
            action=data.get("action", "deny"),
            reason=data.get("reason", ""),
            risk_score=data.get("risk_score", 0.0),
            severity=data.get("severity", "low"),
            matched_rules=data.get("matched_rules", []),
            matched_shards=data.get("matched_shards", []),
            new_shard=data.get("new_shard"),
        )

        if self.raise_on_block and result.blocked:
            raise GuardBlockedError(
                tool=tool,
                reason=result.reason,
                risk_score=result.risk_score,
                severity=result.severity,
                matched_rules=result.matched_rules,
                matched_shards=result.matched_shards,
            )

        return result

    def health(self) -> dict[str, Any]:
        response = self._client.get(f"{self.agent_url}/v1/health")
        response.raise_for_status()
        return response.json()

    def get_session(self, session_id: str | None = None) -> dict[str, Any]:
        sid = session_id or self.session_id
        response = self._client.get(f"{self.agent_url}/v1/session/{sid}")
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GuardClient:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
