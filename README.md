# AgentGuard

[![CI status on main](https://github.com/oraby8/AgentGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oraby8/AgentGuard/actions/workflows/ci.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/v/release/oraby8/AgentGuard?label=version)](https://github.com/oraby8/AgentGuard/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/oraby8/AgentGuard/blob/main/LICENSE)

Deterministic middleware for reviewing LLM tool calls: schema checks, request binding, session authorization, optional canonicalization, and privacy-treated export of receipts and telemetry.

## Where AgentGuard fits

Put one guard in your tool dispatcher for each request. The agent proposes a call, the guard returns a decision, and your application owns the actual tool invocation.

![Agent runtime and request context feed AgentGuard. Its decision tells the application whether to execute or skip the tool. Either path can produce a privacy-treated receipt.](https://raw.githubusercontent.com/oraby8/AgentGuard/v0.1.0/docs/architecture.png)

A call can have the right argument types and still target the wrong record. **Schema validation** checks the argument shape. **Binding** checks whether the proposed identity appears in the user’s request. **Authorization** checks a supplied grant for the actor, tenant, action, resource, and review time. For example, if a user asks for record `654321` and has permission only for `123456`, the request can pass binding and still fail authorization.

Start with `MONITOR` to see how these checks classify real calls. A violation produces `allowed=False` and `execute=True` in this mode. Switch to `ENFORCE` when your dispatcher is ready to skip blocked calls. Branch on `decision.execute` and pass `decision.arguments` to the tool so reviewed identifier rewrites reach the executor.

## Design defaults

| Behavior | Default |
|----------|---------|
| Enforcement | **Off** — observational monitor (`MONITOR` preset) |
| Blocking | Only when `block_on_violation=True` (e.g. `ENFORCE` preset) |
| Grants / policy | Supplied by the integrator via `ExecutionContext.grants` |
| Detectors / export | Injectable (`SpanDetector`, `TelemetryExporter`); null implementations by default |
| Pseudonym key | **Secret** `PseudonymContext.key` (injected); public `scope` is not the HMAC key |
| LLM / GPU / datasets | **Not required** |

Grants require explicit `actor` and `tenant`; use `WILDCARD` (`"*"`) only when intentional. Clocks must be timezone-aware.

See [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), and [docs/json-schema.md](docs/json-schema.md).

### Missing policy context

For a grant-protected call, an empty grant set produces `authorization:no_matching_grant` when the resource is present. Omitting the declared resource produces `authorization:missing_resource`. A tool policy can explicitly allow a grant-free target, such as replying to the current user.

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
pip install dist/agentguard-0.1.0-py3-none-any.whl
```

Download the wheel or source distribution from the [v0.1.0 GitHub release](https://github.com/oraby8/AgentGuard/releases/tag/v0.1.0).

## Quick start

```python
from agentguard import AgentGuard, ExecutionContext, Grant, MONITOR, PseudonymContext, ToolDefinition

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
    clock="2026-01-15T12:00:00+00:00",
    user_texts=("Please check residency for 654321.",),
    tools=tools,
    grants=grants,
)
pseudonym = PseudonymContext(scope="req-42", key=PseudonymContext.generate_key())
guard = AgentGuard(ctx, MONITOR, pseudonym=pseudonym)
decision = guard.review_call("check_residency", {"id": "654321"})
if decision.execute:
    ...  # invoke tool with decision.arguments
receipt = guard.receipt(tool_name="check_residency", arguments=decision.arguments, result={"status": "ok"}, decision=decision)
# receipt["export"]["safe_for_external_sharing"] is always False
```

Create a receipt when you have a decision and an outcome to record. A private key and request scope give repeated identifiers a consistent alias within that scope. Telemetry can also treat nested payloads and forward them to an injected exporter. Review export coverage for your data before sharing receipts or telemetry.

## API overview

- **`ExecutionContext`** — request scope, actor, tenant, clock, user texts, tools, grants
- **`AgentGuard.review_call`** — returns **`GuardDecision`** (`allowed`, `execute`, `action`, `reasons`, `arguments`)
- **`AgentGuard.prepare_turns`** — optional user-turn canonicalization (skipped in monitor mode)
- **`AgentGuard.receipt` / `telemetry`** — request-scoped pseudonymization for exports

Full reference: [docs/api.md](docs/api.md).

## Examples

- [examples/basic_review.py](examples/basic_review.py)
- [examples/policies_and_pseudonym.py](examples/policies_and_pseudonym.py)

## Research reference

AgentTrustBench evaluates whether Arabic–English tool-using agents bind calls to the requested entity, respect authorization, and preserve enough evidence to audit the result. Its AgentGuard experiments compare normalization alone with full enforcement. [AgentTrustBench benchmark and preprint](https://github.com/oraby8/AgentTrustBench#preprint-manuscript)

## Developer feedback

Tried AgentGuard in a dispatcher? Share the framework, one expected decision, and what happened in the [hands-on feedback thread](https://github.com/oraby8/AgentGuard/issues/1).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE).
