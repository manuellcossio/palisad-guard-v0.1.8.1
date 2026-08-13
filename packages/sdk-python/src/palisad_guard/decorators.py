from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

from palisad_guard.client import GuardClient

F = TypeVar("F", bound=Callable[..., Any])


def guarded(
    client: GuardClient,
    tool_name: str | None = None,
) -> Callable[[F], F]:
    """Decorator that routes function calls through Palisad Guard.

    Usage:
        client = GuardClient("http://localhost:9090")

        @guarded(client, tool_name="shell.execute")
        def run_command(command: str) -> str:
            ...
    """

    def decorator(fn: F) -> F:
        name = tool_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            invoke_args: dict[str, Any] = {}
            if args:
                invoke_args["args"] = list(args)
            invoke_args.update(kwargs)

            client.invoke(tool=name, args=invoke_args)
            return fn(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
