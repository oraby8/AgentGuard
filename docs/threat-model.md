# AgentGuard threat model (v0.1)

## Assets

- User-visible conversation text and tool arguments (may contain identifiers)
- Session authorization grants (actor, tenant, resource, actions)
- Tool execution effects downstream of the agent runtime
- Exported receipts/telemetry leaving the trust boundary

## Trust boundaries

| Component | Trust assumption |
|-----------|------------------|
| AgentGuard runtime | Runs in the same process as the integrator; not hardened against memory attacks |
| Pseudonym HMAC key | Secret held by integrator; compromise enables offline guessing aids, not reversal of raw values from aliases alone |
| Public `scope` | Non-secret request label; safe to log for correlation |
| Span detector plugin | Trusted as configured; malicious detector could mis-label spans |
| Grant store | Supplied by integrator; guard does not persist or sync grants |

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|--------|------------|---------------|
| Tool call on wrong identifier | Binding policy (`strict` / `permissive`) | Permissive mode skips binding without request text |
| Cross-tenant grant reuse | Explicit actor/tenant match; wildcard only via `WILDCARD` | Misconfigured `"*"` grants |
| Expired/revoked grants | Timezone-aware clock; `revoked` and `revoked_at` | Clock skew if host time wrong |
| Schema bypass | Subset or strict JSON Schema checks | Subset ignores `enum`, `pattern`, etc. unless `schema_mode=strict` |
| Identifier leak via exports | Rule-based + optional detector pseudonymization; export metadata denies “safe” by default | Novel identifier formats, non-text channels |
| Scope used as HMAC key | Separate `PseudonymContext.key` from `scope` | Weak or leaked keys |
| Monitor mode silent block | `observational` forces `execute=True` and deep-copied arguments | Integrator may ignore `reasons` |
| Mutable argument aliasing | `review_call` deep-copies inputs for decisions | Caller mutates nested objects before copy |

## Non-goals

- Preventing a compromised host from reading raw arguments
- Stopping model-chosen tool names outside the declared tool list (reports `unknown_tool`)
- Replacing OAuth, mTLS, or service mesh policy