# Changelog

## 0.1.0 — 2026-12-28

First stable release.

- Require declared resources for protected reads and snapshot nested arguments before normalization
- Mask credential fields in receipts and limit exported access metadata
- Reject unsupported strict schemas and report validation failures without rejected values

- Redact `PseudonymContext` secret key from `repr` / `str` and dataclass display
- CI lint fix; wheel-only install verification and example smoke tests
- Documentation cleanup; PyPI name availability documented (not published)

## 0.1.0rc2 — 2026-12-28

Security and API hardening release.

- Separate pseudonym HMAC keys from public scopes (`PseudonymContext`)
- Timezone-aware grant expiry/revocation; explicit grant actor/tenant/WILDCARD matching
- Remove implicit `deliver` action alias; per-tool `ToolAuthorizationPolicy`
- Strict/permissive binding policies with explicit missing/ambiguous/conflict reasons
- JSON Schema subset documented; `schema_mode=strict` rejects unsupported constraints; optional `jsonschema` extra
- `validate_settings` enforces monitor invariants (no block, no rewrite)
- Telemetry/receipt export envelope with `export.safe_for_external_sharing: false`
- Sensitive key names and numeric identifier redaction; nested structure handling
- `py.typed`, `SECURITY.md`, threat model, regression tests, install tests

## 0.1.0rc1 — 2026-12-28

Initial standalone release candidate.

- Typed public API: `ExecutionContext`, `GuardSettings`, `GuardDecision`, `AgentGuard`
- Schema-aware identifier canonicalization and binding verification
- Session grant authorization with tenant, actor, expiry, and revocation checks
- Default observational monitoring (`MONITOR`); explicit `ENFORCE` preset for blocking
- Privacy-treated receipts and nested telemetry redaction (canonicalization-aware pseudonyms)
- Injectable `SpanDetector` and `TelemetryExporter` (null defaults)
- Unit and synthetic integration tests; CI workflow
- No benchmark datasets, oracles, or experiment runners