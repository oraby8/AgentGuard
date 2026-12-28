#!/usr/bin/env python3
"""Minimal monitor-mode review loop (no LLM required)."""

from __future__ import annotations

from agentguard import AgentGuard, ENFORCE, ExecutionContext, Grant, MONITOR, PseudonymContext, ToolDefinition

TOOL = ToolDefinition(
    name="check_residency",
    identity="id",
    parameters={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
)
GRANT = Grant(actor="demo", tenant="demo", resource="654321", actions=("check_residency",))
CTX = ExecutionContext(
    scope="demo-scope",
    actor="demo",
    tenant="demo",
    clock="2026-12-28T12:00:00+00:00",
    user_texts=("Verify residency 654321.",),
    tools=(TOOL,),
    grants=(GRANT,),
)
KEY = PseudonymContext.generate_key()
PSEUDO = PseudonymContext(scope="demo-scope", key=KEY)


def main() -> None:
    monitor = AgentGuard(CTX, MONITOR, pseudonym=PSEUDO)
    bad = monitor.review_call("check_residency", {"id": "999999"})
    print("monitor wrong id:", bad.action, bad.reasons)

    enforce = AgentGuard(CTX, ENFORCE, pseudonym=PSEUDO)
    blocked = enforce.review_call("check_residency", {"id": "999999"})
    print("enforce wrong id:", blocked.action, blocked.execute)

    ok = enforce.review_call("check_residency", {"id": "654321"})
    receipt = enforce.receipt(
        tool_name="check_residency",
        arguments=ok.arguments,
        result={"status": "valid"},
        decision=ok,
    )
    print("export safe flag:", receipt["export"]["safe_for_external_sharing"])
    print("raw id in receipt:", "654321" in str(receipt))


if __name__ == "__main__":
    main()