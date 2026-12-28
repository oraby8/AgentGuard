"""Request binding policies."""

from __future__ import annotations

from typing import Any, Literal

from agentguard.canonicalize import BLOCKED_FIELDS, ambiguous_identities, identity_key
from agentguard.request_context import collision_in_request, request_identifiers

BindingPolicy = Literal["strict", "permissive"]


def binding_violations(
    *,
    policy: BindingPolicy,
    tool: dict[str, Any],
    arguments: dict[str, Any],
    user_texts: list[str],
) -> list[str]:
    identity = tool.get("identity")
    if not identity or identity in BLOCKED_FIELDS or identity not in arguments:
        return []
    proposed = str(arguments.get(identity) or "")
    if not proposed:
        return ["binding:missing_identity"]
    joined = " \n".join(user_texts)
    if ambiguous_identities(joined):
        return ["binding:ambiguous_request"]
    if collision_in_request(user_texts):
        return ["binding:conflicting_identities"]
    mentioned = set(request_identifiers(user_texts))
    if not mentioned:
        if policy == "strict":
            return ["binding:missing_request_context"]
        return []
    if identity_key(proposed) not in mentioned:
        return ["binding:identity_not_in_request"]
    return []
