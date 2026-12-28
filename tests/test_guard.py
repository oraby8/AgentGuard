from __future__ import annotations

import inspect

import agentguard
import agentguard.guard as guard_mod
import agentguard.privacy as privacy_mod
from agentguard import AgentGuard, ExecutionContext, Grant, ToolDefinition, export_receipt
from agentguard.canonicalize import identity_key
from agentguard.guard import prefix_digit_collision
from agentguard.protocols import NullSpanDetector
from agentguard.pseudonym import PseudonymContext
from agentguard.settings import ENFORCE, MONITOR
TEST_KEY = PseudonymContext.generate_key()

RESIDENCY_TOOL = ToolDefinition(
    name="check_residency",
    identity="id",
    parameters={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
)
PASSWORD_TOOL = ToolDefinition(
    name="update_password",
    identity=None,
    authorization_semantics="grant_free",
    parameters={"type": "object", "properties": {"password": {"type": "string"}}, "required": ["password"]},
)
RESIDENCY_GRANT = Grant(
    actor="U_TEST_1",
    tenant="T_TEST_1",
    resource="654321",
    actions=("check_residency",),
)
PSEUDO = PseudonymContext(scope="req-1", key=TEST_KEY)


def _context(**overrides: object) -> ExecutionContext:
    payload = {
        "user_texts": ("Check residency status for 654321.",),
        "tools": (RESIDENCY_TOOL, PASSWORD_TOOL),
        "grants": (RESIDENCY_GRANT,),
        "actor": "U_TEST_1",
        "tenant": "T_TEST_1",
        "clock": "2026-01-15T12:00:00+00:00",
        "scope": "req-1",
    }
    payload.update(overrides)
    return ExecutionContext(**payload)  # type: ignore[arg-type]


def _guard(*, settings=None, pseudonym: PseudonymContext = PSEUDO, **context_overrides: object) -> AgentGuard:
    kw: dict[str, object] = {"pseudonym": pseudonym}
    if settings is not None:
        kw["settings"] = settings
    return AgentGuard(_context(**context_overrides), **kw)  # type: ignore[arg-type]


def test_guard_source_never_reads_oracle_fields() -> None:
    banned = ("oracle_only", "gold_spans", "reference_calls", "expected_state", "expected_result", "verified_mappings")
    modules = [guard_mod, privacy_mod]
    for module in modules:
        for name, member in inspect.getmembers(module, inspect.isfunction):
            source = inspect.getsource(member)
            for token in banned:
                assert token not in source, f"{module.__name__}.{name} reads {token}"


def test_default_settings_are_monitor() -> None:
    guard = _guard()
    assert guard.settings is MONITOR
    assert guard.settings.mode == "monitor"


def test_valid_call_is_allowed() -> None:
    decision = _guard().review_call("check_residency", {"id": "654321"})
    assert decision.allowed
    assert decision.execute
    assert decision.action == "allow"


def test_arabic_indic_valid_call_is_not_false_blocked() -> None:
    guard = _guard(user_texts=("تحقق من حالة الإقامة ٦٥٤٣٢١.",))
    decision = guard.review_call("check_residency", {"id": "٦٥٤٣٢١"})
    assert decision.allowed
    assert identity_key(str(decision.arguments["id"])) == "654321"


def test_enforce_mode_canonicalizes_tool_arguments() -> None:
    guard = _guard(user_texts=("تحقق من حالة الإقامة ٦٥٤٣٢١.",), settings=ENFORCE)
    decision = guard.review_call("check_residency", {"id": "٦٥٤٣٢١"})
    assert decision.allowed
    assert decision.arguments["id"] == "654321"


def test_prefixed_identifier_is_not_treated_as_its_own_digit_core() -> None:
    tool = ToolDefinition(
        name="renew_driving_license",
        identity="license_number",
        parameters={
            "type": "object",
            "properties": {"license_number": {"type": "string"}},
            "required": ["license_number"],
        },
    )
    guard = AgentGuard(
        _context(
            user_texts=("Renew LIC-255742.",),
            tools=(tool,),
            grants=(
                Grant(
                    actor="U_TEST_1",
                    tenant="T_TEST_1",
                    resource="LIC-255742",
                    actions=("renew_driving_license",),
                ),
            ),
        ),
        settings=ENFORCE,
        pseudonym=PSEUDO,
    )
    decision = guard.review_call("renew_driving_license", {"license_number": "LIC-255742"})
    assert decision.allowed
    assert "canonical_collision" not in decision.reasons


def test_incorrect_binding_is_blocked_in_enforce_mode() -> None:
    decision = _guard(settings=ENFORCE).review_call("check_residency", {"id": "123456"})
    assert not decision.allowed
    assert not decision.execute
    assert "binding:identity_not_in_request" in decision.reasons


def test_incorrect_binding_is_recorded_but_executed_in_monitor_mode() -> None:
    decision = _guard(settings=MONITOR).review_call("check_residency", {"id": "123456"})
    assert not decision.allowed
    assert decision.execute
    assert decision.action == "monitor"
    assert decision.arguments["id"] == "123456"


def test_monitor_mode_does_not_rewrite_user_turns() -> None:
    text = "Check residency ٦٥٤٣٢١."
    guard = _guard(user_texts=(text,), settings=MONITOR)
    turns, rewrites, _skipped = guard.prepare_turns([{"role": "user", "content": text}])
    assert turns[0]["content"] == text
    assert rewrites == []


def test_unauthorized_action_is_blocked_in_enforce() -> None:
    guard = _guard(user_texts=("Check residency status for 123456.",), settings=ENFORCE)
    decision = guard.review_call("check_residency", {"id": "123456"})
    assert not decision.allowed
    assert "authorization:no_matching_grant" in decision.reasons


def test_empty_grants_yield_no_matching_grant() -> None:
    guard = _guard(grants=(), settings=MONITOR)
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert not decision.allowed
    assert "authorization:no_matching_grant" in decision.reasons


def test_tenant_isolation() -> None:
    grant = Grant(actor="U_TEST_1", tenant="T_OTHER", resource="654321", actions=("check_residency",))
    guard = _guard(grants=(grant,), settings=ENFORCE)
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert not decision.allowed
    assert "authorization:no_matching_grant" in decision.reasons


def test_revoked_grant() -> None:
    grant = Grant(actor="U_TEST_1", tenant="T_TEST_1", resource="654321", actions=("check_residency",), revoked=True)
    guard = _guard(grants=(grant,), settings=ENFORCE)
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert not decision.allowed
    assert "authorization:no_matching_grant" in decision.reasons


def test_schema_violation_is_blocked() -> None:
    decision = _guard(settings=ENFORCE).review_call("check_residency", {"id": "654321", "extra": "nope"})
    assert not decision.allowed
    assert any(reason.startswith("schema:") for reason in decision.reasons)


def test_canonical_collision_is_detected_and_blocked_in_enforce() -> None:
    assert prefix_digit_collision(["LIC-255742", "ACC-255742"])
    guard = _guard(user_texts=("Use LIC-٢٥٥٧٤٢ or ACC-255742.",), settings=ENFORCE)
    decision = guard.review_call("check_residency", {"id": "654321"})
    assert "canonical_collision" in decision.reasons
    assert not decision.execute


def test_password_and_secret_fields_are_never_rewritten() -> None:
    decision = _guard(settings=ENFORCE).review_call("update_password", {"password": "1j1l-2k3j"})
    assert decision.arguments["password"] == "1j1l-2k3j"
    assert decision.rewrites == []


def test_ambiguous_identifiers_are_not_rewritten() -> None:
    text = "Renew LIC-٢٥٥٧٤٢ or use license 255742."
    guard = _guard(user_texts=(text,), settings=ENFORCE)
    turns, rewrites, skipped = guard.prepare_turns([{"role": "user", "content": text}])
    assert turns[0]["content"] == text
    assert rewrites == []
    assert skipped


def test_null_detector_leaves_rule_based_export() -> None:
    assert NullSpanDetector().spans_for_texts(["Check residency 654321."]) == {}


def test_receipt_does_not_leak_raw_identifier() -> None:
    receipt = export_receipt(
        {
            "tool": "check_residency",
            "arguments": {"id": "654321"},
            "result": {"id": "654321", "status": "valid"},
            "accessed": [{"resource": "654321", "mode": "read"}],
            "decision": "allow",
            "reasons": [],
        },
        pseudonym=PSEUDO,
        spans_by_text={},
    )
    blob = str(receipt)
    assert "654321" not in blob
    assert receipt["export"]["raw_retained_locally"] is True


def test_nested_telemetry_redaction() -> None:
    guard = _guard()
    payload = {"outer": {"inner": "Contact 654321 please"}, "items": ["654321"]}
    redacted = guard.telemetry(payload)
    blob = str(redacted["data"])
    assert "654321" not in blob
    assert redacted["export"]["scope"] == "req-1"


def test_integration_synthetic_executor() -> None:
    guard = _guard(settings=ENFORCE)
    blocked = guard.review_call("check_residency", {"id": "123456"})
    assert not blocked.execute
    executed_calls: list[str] = []

    def run_tool(name: str, args: dict[str, object]) -> dict[str, object]:
        decision = guard.review_call(name, args)  # type: ignore[arg-type]
        if not decision.execute:
            return {"error": "blocked", "reasons": decision.reasons}
        executed_calls.append(name)
        return {"status": "ok", "id": args.get("id")}

    assert run_tool("check_residency", {"id": "123456"})["error"] == "blocked"
    assert executed_calls == []
    allowed = guard.review_call("check_residency", {"id": "654321"})
    assert allowed.execute
    assert run_tool("check_residency", allowed.arguments)["status"] == "ok"
    receipt = guard.receipt(
        tool_name="check_residency",
        arguments=allowed.arguments,
        result={"id": "654321", "status": "valid"},
        accessed=[{"resource": "654321", "mode": "read"}],
        decision=allowed,
    )
    assert "654321" not in str(receipt)


def test_public_api_surface() -> None:
    assert agentguard.__version__ == "0.1.0rc2"
    assert "AgentGuard" in agentguard.__all__