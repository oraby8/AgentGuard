#!/usr/bin/env python3
"""Configurable tool authorization and pseudonym key injection."""

from __future__ import annotations

from agentguard import (
    AgentGuard,
    ENFORCE,
    ExecutionContext,
    Grant,
    PseudonymContext,
    ToolAuthorizationPolicy,
    ToolDefinition,
    WILDCARD,
)

SEND = ToolDefinition(
    name="send_message",
    identity="recipient",
    mutating=True,
    authorization_policy=ToolAuthorizationPolicy(
        resource_argument="recipient",
        grant_free_targets=frozenset({"user_reply"}),
        authorized_actions=("send_message",),
    ),
    parameters={
        "type": "object",
        "properties": {"recipient": {"type": "string"}, "text": {"type": "string"}},
        "required": ["recipient", "text"],
    },
)
CTX = ExecutionContext(
    scope="msg-req",
    actor="agent",
    tenant="acme",
    clock="2026-12-28T12:00:00+00:00",
    user_texts=("Send a message to PARTNER-4242.",),
    tools=(SEND,),
    grants=(Grant(actor=WILDCARD, tenant="acme", resource="PARTNER-4242", actions=("send_message",)),),
)
KEY = PseudonymContext.generate_key()


def main() -> None:
    guard = AgentGuard(CTX, ENFORCE, pseudonym=PseudonymContext(scope=CTX.scope, key=KEY))
    free = guard.review_call("send_message", {"recipient": "user_reply", "text": "thanks"})
    paid = guard.review_call("send_message", {"recipient": "PARTNER-4242", "text": "ping"})
    denied = guard.review_call("send_message", {"recipient": "stranger", "text": "nope"})
    assert free.execute and paid.execute
    assert not denied.execute and "authorization:no_matching_grant" in denied.reasons
    print("user_reply allowed:", free.allowed)
    print("partner allowed:", paid.allowed)
    print("stranger denied:", denied.reasons)


if __name__ == "__main__":
    main()