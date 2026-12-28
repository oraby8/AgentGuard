# AgentGuard API

## Types

### `PseudonymContext`

| Field | Description |
|-------|-------------|
| `scope` | Public request label (logs, correlation) |
| `key` | Secret HMAC key (≥16 bytes); inject via `PseudonymContext.generate_key()` |

Same canonical value within one `(scope, key)` pair yields a stable alias. Different scopes diverge even with the same key.

### `ExecutionContext`

| Field | Description |
|-------|-------------|
| `scope` | Request id (not used as HMAC key) |
| `actor` / `tenant` | Principal for grant matching |
| `clock` | Timezone-aware ISO instant (`Z` or `+00:00`) |
| `user_texts` | Agent-visible user utterances for binding |
| `tools` / `grants` | Declared tools and session grants |

### `Grant`

Required `actor` and `tenant`. Use `WILDCARD` (`"*"`) only when any value is intended. Optional `expires_at`, `revoked`, `revoked_at` (timezone-aware).

### `ToolAuthorizationPolicy`

- `resource_argument` — argument holding the protected resource (defaults to tool `identity`)
- `grant_free_targets` — argument values that skip grant lookup
- `authorized_actions` — grant action names (default: tool name only)

### `GuardSettings`

| Field | Default | Notes |
|-------|---------|-------|
| `observational` | `True` in `MONITOR` | Forces execute; no rewrites |
| `block_on_violation` | `False` in `MONITOR` | Incompatible with observational |
| `binding_policy` | `strict` | `permissive` skips binding without request identifiers |
| `schema_mode` | `subset` | `strict` rejects unsupported schema keywords |
| `schema_engine` | `subset` | `jsonschema` optional extra |

Call `validate_settings()` or construct `AgentGuard` (validates automatically).

### `GuardDecision`

- `allowed`, `execute`, `action`, `reasons`, `arguments` (deep copy of inputs in monitor mode)

## `AgentGuard`

```python
AgentGuard(
    context,
    settings=None,
    *,
    span_detector=None,
    telemetry_exporter=None,
    clock=None,
    pseudonym=None,  # required for receipt/telemetry export
)
```

## Export envelope

`export_receipt` and `redact_payload` return metadata under `export`:

- `coverage`: `rule_based_only` or `rule_based_and_detector`
- `safe_for_external_sharing`: always `false`
- `raw_retained_locally`: `true` for receipts

Telemetry shape: `{"data": ..., "export": ...}`.

## Reason codes (non-exhaustive)

| Code | Meaning |
|------|---------|
| `binding:missing_request_context` | Strict binding; no identifiers in user text |
| `binding:ambiguous_request` | Conflicting identifier prefixes |
| `binding:conflicting_identities` | Canonical collision in request |
| `authorization:no_matching_grant` | No grant matches actor/tenant/action/resource/time |

See [json-schema.md](json-schema.md) and [threat-model.md](threat-model.md).