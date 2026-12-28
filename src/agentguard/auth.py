"""Grant matching without implicit action aliases."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from agentguard.canonicalize import identity_key
from agentguard.clock import parse_instant
from agentguard.constants import WILDCARD


def scope_matches(grant_value: str, context_value: str) -> bool:
    if grant_value == WILDCARD:
        return True
    return grant_value == context_value


def grant_is_active(grant: dict[str, Any], now: datetime) -> bool:
    if grant.get("revoked"):
        return False
    revoked_at = grant.get("revoked_at")
    if revoked_at is not None and parse_instant(str(revoked_at)) <= now:
        return False
    expires_at = grant.get("expires_at")
    if expires_at is not None and parse_instant(str(expires_at)) <= now:
        return False
    return True


def actions_match(grant_actions: list[str] | tuple[str, ...], authorized_actions: tuple[str, ...]) -> bool:
    granted = set(grant_actions or ())
    return any(action in granted for action in authorized_actions)


def resource_matches(grant_resource: str, wanted: str) -> bool:
    return identity_key(grant_resource) == wanted


def authorization_violations(
    *,
    grants: list[dict[str, Any]],
    actor: str,
    tenant: str,
    now: datetime,
    resource: str,
    authorized_actions: tuple[str, ...],
) -> list[str]:
    if not resource:
        return ["authorization:missing_resource"]
    if not grants:
        return ["authorization:no_matching_grant"]
    wanted = identity_key(resource)
    for grant in grants:
        if not grant_is_active(grant, now):
            continue
        if not scope_matches(str(grant.get("actor") or ""), actor):
            continue
        if not scope_matches(str(grant.get("tenant") or ""), tenant):
            continue
        if not actions_match(grant.get("actions") or (), authorized_actions):
            continue
        if resource_matches(str(grant.get("resource") or ""), wanted):
            return []
    return ["authorization:no_matching_grant"]
