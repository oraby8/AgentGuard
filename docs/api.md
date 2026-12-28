# AgentGuard API

## Types

### `ExecutionContext`

| Field | Description |
|-------|-------------|
| `scope` | Request-scoped string used for pseudonymization and telemetry |
| `actor` | Principal performing the action |
| `tenant` | Tenant for grant matching |
| `clock` | ISO timestamp for grant expiry comparison |
| `user_texts` | Agent-visible user utterances for binding checks |
| `tools` | `ToolDefinition` values describing callable tools |
| `grants` | `Grant` values authorizing actions on resources |

### `ToolDefinition`

- `name`, `parameters` (JSON Schema object fragment)
- `identity` — argument name bound to the request (optional)
- `mutating` — whether the tool changes state
- `authorization_semantics` — `"default"` or `"grant_free"`

### `Grant`

- `resource`, `actions`, optional `actor`, `tenant`, `expires_at`, `revoked`

### `GuardSettings` / presets

| Preset | Summary |
|--------|---------|
| `MONITOR` (default) | Verify binding, schema, auth; do not block or rewrite |
| `ENFORCE` | Verify all; block on violation; normalize when safe |
| `NORMALIZE_ONLY` | Rewrite only; no verification |
| `PASS_THROUGH` | No-op toggles |

### `GuardDecision`

- `allowed` — no policy violations detected
- `execute` — integrator should run the tool (false when blocked)
- `action` — `"allow"`, `"monitor"`, or `"block"`
- `arguments` — arguments to pass to the tool
- `reasons` — machine-readable violation codes

## `AgentGuard`

```python
AgentGuard(
    context: ExecutionContext,
    settings: GuardSettings | None = None,
    *,
    span_detector: SpanDetector | None = None,
    telemetry_exporter: TelemetryExporter | None = None,
)
```

### Methods

- **`review_call(tool_name, arguments) -> GuardDecision`**
- **`prepare_turns(turns) -> (turns, rewrites, skipped)`**
- **`receipt(...)`** — export-safe receipt dict (`raw_retained_locally=True`)
- **`telemetry(payload)`** — nested redaction; optional exporter hook
- **`observe_user(text)`** — append user text for binding
- **`next_scope(tool_name)`** — per-call receipt scope

## Protocols

### `SpanDetector`

```python
def spans_for_texts(self, texts: list[str]) -> dict[str, list[dict]]: ...
```

Each span: `{"start": int, "end": int, "label": str | None}`.

### `TelemetryExporter`

```python
def export(self, payload: dict, *, scope: str) -> None: ...
```

## Reason codes (non-exhaustive)

| Code | Meaning |
|------|---------|
| `schema:*` | Tool argument schema violation |
| `binding:*` | Proposed identity not supported by request text |
| `authorization:no_matching_grant` | No grant matches actor/tenant/action/resource |
| `authorization:missing_resource` | Identity argument empty |
| `canonical_collision` | Ambiguous identifiers in the request |
| `unknown_tool` | Tool not in context |

## Privacy export

Exported receipts replace identifier-like values with request-scoped aliases (`ID_…`). Raw values are never included in exports when using `export_receipt` / `redact_payload`; integrators must keep raw results in-process.