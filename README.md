# AgentGuard

Deterministic middleware for reviewing LLM tool calls: schema checks, request binding, session authorization, optional canonicalization, and privacy-treated export of receipts and telemetry.

This library was extracted from the [AgentTrustBench](https://github.com/oraby8/AgentTrustBench) research codebase (commit `5e0975b`). It is **research-informed tooling**, not a production security product and not a complete privacy guarantee. See [ATTRIBUTION.md](ATTRIBUTION.md).

## Design defaults

| Behavior | Default |
|----------|---------|
| Enforcement | **Off** — observational monitor (`MONITOR` preset) |
| Blocking | Only when `block_on_violation=True` (e.g. `ENFORCE` preset) |
| Grants / policy | Supplied by the integrator via `ExecutionContext.grants` |
| Detectors / export | Injectable (`SpanDetector`, `TelemetryExporter`); null implementations by default |
| LLM / GPU / datasets | **Not required** |

### Missing policy context

When `verify_authorization` is enabled and `grants` is empty, every mutating or identity-bearing tool call receives `authorization:no_matching_grant`. The guard does not invent grants. In monitor mode the call may still execute (`action=monitor`); in enforce mode execution is blocked.

## Install (local)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Build a wheel:

```bash
pip install build
python -m build
pip install dist/agentguard-0.1.0rc1-py3-none-any.whl
```

PyPI publication is intentionally deferred until explicitly requested.

## Quick start

```python
from agentguard import AgentGuard, ExecutionContext, Grant, MONITOR, ToolDefinition

tools = (
    ToolDefinition(
        name="check_residency",
        identity="id",
        parameters={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
    ),
)
grants = (Grant(actor="user-1", tenant="acme", resource="654321", actions=("check_residency",)),)
ctx = ExecutionContext(
    scope="req-42",
    actor="user-1",
    tenant="acme",
    clock="2026-01-15T12:00:00Z",
    user_texts=("Please check residency for 654321.",),
    tools=tools,
    grants=grants,
)
guard = AgentGuard(ctx, MONITOR)
decision = guard.review_call("check_residency", {"id": "654321"})
if decision.execute:
    ...  # invoke tool with decision.arguments
receipt = guard.receipt(tool_name="check_residency", arguments=decision.arguments, result={"status": "ok"}, decision=decision)
```

Use `ENFORCE` instead of `MONITOR` to block on violations and normalize identifiers where safe.

## API overview

- **`ExecutionContext`** — request scope, actor, tenant, clock, user texts, tools, grants
- **`AgentGuard.review_call`** — returns **`GuardDecision`** (`allowed`, `execute`, `action`, `reasons`, `arguments`)
- **`AgentGuard.prepare_turns`** — optional user-turn canonicalization (skipped in monitor mode)
- **`AgentGuard.receipt` / `telemetry`** — request-scoped pseudonymization for exports

Full reference: [docs/api.md](docs/api.md).

## Examples

- [examples/basic_review.py](examples/basic_review.py)

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE).