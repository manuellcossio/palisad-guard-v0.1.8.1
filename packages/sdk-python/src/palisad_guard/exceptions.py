class GuardBlockedError(Exception):
    """Raised when Palisad Guard blocks a tool invocation."""

    def __init__(
        self,
        tool: str,
        reason: str,
        risk_score: float = 0.0,
        severity: str = "high",
        matched_rules: list[str] | None = None,
        matched_shards: list[str] | None = None,
    ):
        self.tool = tool
        self.reason = reason
        self.risk_score = risk_score
        self.severity = severity
        self.matched_rules = matched_rules or []
        self.matched_shards = matched_shards or []
        super().__init__(f"Blocked [{severity}] {tool}: {reason}")


class GuardUnavailableError(GuardBlockedError):
    """Raised when the runtime agent cannot be reached (fail-closed)."""

    def __init__(self, tool: str, reason: str):
        super().__init__(tool=tool, reason=reason, severity="critical")
