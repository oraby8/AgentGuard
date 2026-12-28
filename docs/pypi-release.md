# PyPI release checklist (not published)

**Package name:** `agentguard`  
**Availability check (2026-12-28):** `https://pypi.org/pypi/agentguard/json` returned **404** — the project name was not registered on PyPI at check time.

Do **not** publish until explicitly approved. When ready:

1. Confirm name availability again (`curl -sS -o /dev/null -w '%{http_code}' https://pypi.org/pypi/agentguard/json`).
2. Build: `python -m build`
3. Upload with trusted publishing or API token: `twine upload dist/*` (maintainer only).

This repository intentionally has no publish automation in CI.