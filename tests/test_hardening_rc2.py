from __future__ import annotations

import pytest

from agentguard import (
    WILDCARD,
    AgentGuard,
    ExecutionContext,
    Grant,
    GuardSettings,
    IncompatibleGuardSettings,
    PseudonymContext,
    ToolAuthorizationPolicy,
    ToolDefinition,
    export_receipt,
    validate_settings,
)
from agentguard.constants import WILDCARD as WC
from agentguard.schema import schema_definition_problems
from agentguard.settings import ENFORCE, MONITOR

RESIDENCY_TOOL = ToolDefinition(
    name="check_residency",
    identity="id",
    parameters={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
)
KEY = PseudonymContext.generate_key()


def _ctx(**overrides: object) -> ExecutionContext:
    base = {
        "user_texts": ("Check residency 654321.",),
        "tools": (RESIDENCY_TOOL,),
        "grants": (Grant(actor="U1", tenant="T1", resource="654321", actions=("check_residency",)),),
        "actor": "U1",
        "tenant": "T1",
        "clock": "2026-01-15T12:00:00+00:00",
        "scope": "req-a",
    }
    base.update(overrides)
    return ExecutionContext(**base)  # type: ignore[arg-type]


def test_hmac_key_separate_from_public_scope() -> None:
    pseudo_a = PseudonymContext(scope="public-a", key=KEY)
    pseudo_b = PseudonymContext(scope="public-b", key=KEY)
    assert pseudo_a.token("654321") != pseudo_b.token("654321")
    assert pseudo_a.token("654321") == PseudonymContext(scope="public-a", key=KEY).token("654321")


def test_pseudonym_requires_minimum_key_length() -> None:
    with pytest.raises(ValueError):
        PseudonymContext(scope="s", key=b"short")


def test_wildcard_grant_requires_explicit_star() -> None:
    grant = Grant(actor=WILDCARD, tenant=WILDCARD, resource="654321", actions=("check_residency",))
    guard = AgentGuard(_ctx(grants=(grant,)), settings=ENFORCE, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert decision.allowed
    assert WC == "*"


def test_grant_without_wildcard_rejects_other_actor() -> None:
    grant = Grant(actor="OTHER", tenant="T1", resource="654321", actions=("check_residency",))
    guard = AgentGuard(_ctx(grants=(grant,)), settings=ENFORCE, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert "authorization:no_matching_grant" in decision.reasons


def test_no_implicit_deliver_action_alias() -> None:
    grant = Grant(actor="U1", tenant="T1", resource="654321", actions=("deliver",))
    guard = AgentGuard(_ctx(grants=(grant,)), settings=ENFORCE, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert not decision.allowed


def test_timezone_aware_expiry() -> None:
    grant = Grant(
        actor="U1",
        tenant="T1",
        resource="654321",
        actions=("check_residency",),
        expires_at="2026-01-15T11:00:00+00:00",
    )
    guard = AgentGuard(_ctx(grants=(grant,)), settings=ENFORCE, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert "authorization:no_matching_grant" in decision.reasons


def test_revoked_at_instant() -> None:
    grant = Grant(
        actor="U1",
        tenant="T1",
        resource="654321",
        actions=("check_residency",),
        revoked_at="2026-01-15T11:00:00+00:00",
    )
    guard = AgentGuard(_ctx(grants=(grant,)), settings=ENFORCE, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert not decision.allowed


def test_export_never_marked_safe_for_external_sharing() -> None:
    receipt = export_receipt(
        {"tool": "t", "arguments": {"id": "654321"}, "result": {}, "accessed": []},
        pseudonym=PseudonymContext(scope="req-1", key=KEY),
    )
    assert receipt["export"]["safe_for_external_sharing"] is False
    assert receipt["export"]["coverage"] == "rule_based_only"


def test_sensitive_metadata_keys_redacted(pseudonym: PseudonymContext) -> None:
    guard = AgentGuard(_ctx(), pseudonym=pseudonym)
    out = guard.telemetry({"api_key": "654321-secret", "note": "ok"})
    assert out["data"]["api_key"] == "[REDACTED]"
    assert out["export"]["safe_for_external_sharing"] is False


def test_numeric_identifier_fields_redacted(pseudonym: PseudonymContext) -> None:
    guard = AgentGuard(_ctx(), pseudonym=pseudonym)
    out = guard.telemetry({"customer_id": 654321})
    assert "654321" not in str(out["data"])


def test_strict_binding_requires_request_context() -> None:
    guard = AgentGuard(
        _ctx(user_texts=()),
        settings=GuardSettings(binding_policy="strict", observational=False, block_on_violation=True),
        pseudonym=PseudonymContext(scope="s", key=KEY),
    )
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert "binding:missing_request_context" in decision.reasons


def test_permissive_binding_allows_missing_request_context() -> None:
    guard = AgentGuard(
        _ctx(user_texts=()),
        settings=GuardSettings(binding_policy="permissive", observational=True),
        pseudonym=PseudonymContext(scope="s", key=KEY),
    )
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert "binding:missing_request_context" not in decision.reasons


def test_strict_schema_rejects_enum() -> None:
    tool = ToolDefinition(
        name="pick",
        parameters={
            "type": "object",
            "properties": {"color": {"type": "string", "enum": ["red"]}},
            "required": ["color"],
        },
    )
    guard = AgentGuard(
        _ctx(tools=(tool,)),
        settings=GuardSettings(schema_mode="strict", observational=False, block_on_violation=True),
        pseudonym=PseudonymContext(scope="s", key=KEY),
    )
    decision = guard.review_call("pick", {"color": "red"})
    assert any("unsupported_constraint" in reason for reason in decision.reasons)


def test_tool_policy_grant_free_targets() -> None:
    tool = ToolDefinition(
        name="send_message",
        identity="recipient",
        mutating=True,
        authorization_policy=ToolAuthorizationPolicy(
            resource_argument="recipient",
            grant_free_targets=frozenset({"user_reply"}),
        ),
        parameters={
            "type": "object",
            "properties": {"recipient": {"type": "string"}, "text": {"type": "string"}},
            "required": ["recipient", "text"],
        },
    )
    guard = AgentGuard(
        _ctx(tools=(tool,), grants=(), user_texts=("Reply to user_reply please",)),
        settings=ENFORCE,
        pseudonym=PseudonymContext(scope="s", key=KEY),
    )
    decision = guard.review_call("send_message", {"recipient": "user_reply", "text": "hi"})
    assert decision.allowed


def test_incompatible_observational_and_block() -> None:
    with pytest.raises(IncompatibleGuardSettings):
        validate_settings(GuardSettings(observational=True, block_on_violation=True))


def test_monitor_never_blocks_or_rewrites_arguments() -> None:
    args = {"id": "wrong"}
    guard = AgentGuard(_ctx(), settings=MONITOR, pseudonym=PseudonymContext(scope="s", key=KEY))
    decision = guard.review_call("check_residency", args)
    assert decision.execute
    assert decision.arguments == args
    assert decision.rewrites == []
    args["id"] = "mutated"
    assert decision.arguments["id"] == "wrong"


def test_request_isolation_for_exports() -> None:
    r1 = export_receipt(
        {"tool": "t", "arguments": {"id": "654321"}, "result": {}, "accessed": []},
        pseudonym=PseudonymContext(scope="req-1", key=KEY),
    )
    r2 = export_receipt(
        {"tool": "t", "arguments": {"id": "654321"}, "result": {}, "accessed": []},
        pseudonym=PseudonymContext(scope="req-2", key=KEY),
    )
    assert r1["arguments"]["id"] != r2["arguments"]["id"]


def test_naive_clock_without_timezone_rejected() -> None:
    ctx = ExecutionContext(scope="s", actor="a", tenant="t", clock="2026-01-15T12:00:00", tools=(), grants=())
    with pytest.raises(ValueError):
        AgentGuard(ctx, pseudonym=PseudonymContext(scope="s", key=KEY))


def test_schema_strict_finds_nested_unsupported() -> None:
    assert schema_definition_problems({"properties": {"x": {"enum": ["a"]}}}, mode="strict")


@pytest.mark.parametrize("use_policy_resource", [False, True])
def test_read_requires_declared_resource(use_policy_resource: bool) -> None:
    tool = ToolDefinition(
        name="lookup",
        identity=None if use_policy_resource else "id",
        authorization_policy=ToolAuthorizationPolicy(resource_argument="id") if use_policy_resource else None,
        parameters={"type": "object", "properties": {"id": {"type": "string"}}},
    )
    guard = AgentGuard(_ctx(tools=(tool,), grants=()), ENFORCE)
    decision = guard.review_call("lookup", {})
    assert not decision.execute
    assert "authorization:missing_resource" in decision.reasons


@pytest.mark.parametrize("direct", [False, True])
def test_receipt_masks_credentials_and_limits_access_fields(pseudonym: PseudonymContext, direct: bool) -> None:
    arguments = {"password": "privateword", "details": [{"api_key": "privateword"}]}
    result = {"session_token": "privateword", "status": "ok"}
    accessed = [{"mode": "read", "resource": "654321", "note": "privateword"}]
    if direct:
        receipt = export_receipt(
            {"tool": "lookup", "arguments": arguments, "result": result, "accessed": accessed},
            pseudonym=pseudonym,
        )
    else:
        guard = AgentGuard(_ctx(), ENFORCE, pseudonym=pseudonym)
        receipt = guard.receipt(tool_name="lookup", arguments=arguments, result=result, accessed=accessed)
    assert "privateword" not in str(receipt)
    assert receipt["arguments"]["password"] == "[REDACTED]"
    assert receipt["result"] == {"session_token": "[REDACTED]", "status": "ok"}
    assert receipt["accessed"] == [{"mode": "read", "resource": pseudonym.token("654321")}]


@pytest.mark.parametrize(
    "definition",
    [
        {"$ref": "#/$defs/example"},
        {"type": "array", "items": {"type": "string"}},
        {"type": "object", "required": ["field"]},
        {"type": ["string", "null"]},
    ],
)
def test_strict_schema_blocks_unenforced_shapes(definition: dict) -> None:
    tool = ToolDefinition("lookup", {"type": "object", "properties": {"value": definition}})
    settings = GuardSettings(schema_mode="strict", observational=False, block_on_violation=True)
    decision = AgentGuard(_ctx(tools=(tool,)), settings).review_call("lookup", {})
    assert not decision.execute
    assert any("unsupported_constraint" in reason for reason in decision.reasons)


def test_jsonschema_reason_excludes_rejected_value(pseudonym: PseudonymContext) -> None:
    pytest.importorskip("jsonschema")
    tool = ToolDefinition("lookup", {"properties": {"password": {"type": "integer"}}})
    settings = GuardSettings(
        schema_mode="strict", schema_engine="jsonschema", observational=False, block_on_violation=True
    )
    guard = AgentGuard(_ctx(tools=(tool,)), settings, pseudonym=pseudonym)
    args = {"password": "privateword"}
    decision = guard.review_call("lookup", args)
    assert not decision.execute
    assert decision.reasons == ["schema:jsonschema:validation_failed#/properties/password/type"]
    receipt = guard.receipt(tool_name="lookup", arguments=args, result={}, decision=decision)
    assert "privateword" not in str(receipt)


def test_enforce_snapshots_nested_arguments() -> None:
    tool = ToolDefinition("lookup", {"properties": {"details": {"type": "array"}}})
    guard = AgentGuard(_ctx(tools=(tool,)), ENFORCE)
    args = {"details": [{"value": "before"}]}
    decision = guard.review_call("lookup", args)
    assert decision.execute
    args["details"][0]["value"] = "after"
    assert decision.arguments["details"] == [{"value": "before"}]
