# Changelog

## 0.1.0rc1 — 2026-12-28

Initial standalone release candidate extracted from AgentTrustBench `5e0975b`.

- Typed public API: `ExecutionContext`, `GuardSettings`, `GuardDecision`, `AgentGuard`
- Schema-aware identifier canonicalization and binding verification
- Session grant authorization with tenant, actor, expiry, and revocation checks
- Default observational monitoring (`MONITOR`); explicit `ENFORCE` preset for blocking
- Privacy-treated receipts and nested telemetry redaction (canonicalization-aware pseudonyms)
- Injectable `SpanDetector` and `TelemetryExporter` (null defaults)
- Unit and synthetic integration tests; CI workflow
- No benchmark datasets, oracles, or experiment runners