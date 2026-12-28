# Attribution

Core algorithms in this package were extracted from the **AgentTrustBench** research codebase (commit `5e09775b`), developed as part of the AgentGuard end-to-end evaluation (E006–E007).

- Research repository: [AgentTrustBench](https://github.com/oraby8/AgentTrustBench)
- Manuscript: `paper/main.pdf` in that repository (anonymous preprint; not production security guidance)

Extracted concepts (reimplemented here without benchmark dependencies):

- Oracle-independent identifier canonicalization (E004-B style)
- Request-scoped, canonicalization-aware pseudonymization for exported receipts (E005 style)
- Tool-call schema checks, binding verification, and session grant authorization (AgentGuard middleware)

This standalone library does **not** include AgentTrustBench datasets, evaluation oracles, experiment runners, or private traces.