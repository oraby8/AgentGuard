# Security policy

AgentGuard is **research-informed middleware**, not a certified security product. Treat it as defense-in-depth for tool-call review and export hygiene, not a substitute for platform IAM, network policy, or formal verification.

## Reporting

Report suspected vulnerabilities privately to the repository maintainer (GitHub security contact for `oraby8/AgentGuard`). Do not open public issues for exploitable findings until coordinated disclosure is agreed.

## Supported versions

| Version   | Supported |
|-----------|-----------|
| 0.1.0rc2+ | Yes       |
| < 0.1.0rc2 | No       |

## Operational requirements

1. **Pseudonym keys** — Inject a high-entropy secret (`PseudonymContext.key`, ≥16 bytes; prefer 32). Never commit keys or reuse scopes as keys.
2. **Grants** — Use explicit `actor` and `tenant` on every grant; use `WILDCARD` (`"*"`) only when any principal is intentional.
3. **Clocks** — Provide timezone-aware instants (`+00:00` or `Z`) for `ExecutionContext.clock` and grant expiry/revocation fields.
4. **Exports** — Receipts and telemetry include `export.safe_for_external_sharing: false`. Do not treat exports as fully redacted without reviewing coverage and detector configuration.
5. **Monitor vs enforce** — Default `MONITOR` observes only; enable `ENFORCE` explicitly when blocking is required.

## Out of scope

- LLM prompt injection prevention
- Tool sandboxing or syscall isolation
- Guaranteed PII elimination without human review