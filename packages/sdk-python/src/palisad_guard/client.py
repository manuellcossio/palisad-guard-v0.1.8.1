from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from palisad_guard.exceptions import GuardBlockedError, GuardUnavailableError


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
    from_cache: bool = False
    elapsed_ms: float = 0.0
    layers_hit: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return not self.allowed


class GuardClient:
    """HTTP client for the Palisad Guard runtime agent.

    Fail-closed by default: if the agent is unreachable, the SDK raises
    ``GuardUnavailableError`` (a ``GuardBlockedError``) so the tool does not run.
    """

    def __init__(
        self,
        agent_url: str = "http://localhost:9090",
        session_id: str = "default",
        agent_id: str | None = None,
        timeout: float = 2.0,
        raise_on_block: bool = True,
        fail_closed: bool = True,
    ):
        self.agent_url = agent_url.rstrip("/")
        self.session_id = session_id
        self.agent_id = agent_id
        self.timeout = timeout
        self.raise_on_block = raise_on_block
        self.fail_closed = fail_closed
        self._client = httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(timeout, 0.5)),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )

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

        try:
            response = self._client.post(
                f"{self.agent_url}/v1/invoke",
                json=payload,
            )
        except httpx.RequestError as exc:
            return self._unavailable(tool, f"guard unreachable: {exc}")

        if response.status_code not in (200, 403):
            return self._unavailable(tool, f"guard http {response.status_code}")

        try:
            data = response.json()
        except ValueError:
            return self._unavailable(tool, "guard returned non-json")

        result = GuardResult(
            allowed=bool(data.get("allowed", False)),
            action=data.get("action", "deny"),
            reason=data.get("reason", ""),
            risk_score=float(data.get("risk_score", 0.0) or 0.0),
            severity=data.get("severity", "low"),
            matched_rules=data.get("matched_rules") or [],
            matched_shards=data.get("matched_shards") or [],
            new_shard=data.get("new_shard"),
            from_cache=bool(data.get("from_cache", False)),
            elapsed_ms=float(data.get("elapsed_ms", 0) or 0),
            layers_hit=data.get("layers_hit") or [],
            evidence=data.get("evidence") or [],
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

    def _unavailable(self, tool: str, reason: str) -> GuardResult:
        if self.fail_closed:
            err = GuardUnavailableError(tool=tool, reason=reason)
            if self.raise_on_block:
                raise err
            return GuardResult(allowed=False, action="deny", reason=reason, severity="critical")
        raise GuardUnavailableError(tool=tool, reason=reason)
