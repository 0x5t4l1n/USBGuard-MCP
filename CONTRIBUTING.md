# Contributing

```bash
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

Rules that keep this project safe:

1. **Stay read-only.** Do not add tools or backend operations that authorize, block, reject,
   modify policy/config, control the daemon, or execute arbitrary commands. Any such capability
   needs a separate written security design first.
2. **Untrusted data stays in data.** Finding `summary`/`remediation` text is a fixed template; never
   interpolate device names, serials, rule text or event text into it.
3. **Verify, don't assume.** Every USBGuard command/format must be confirmed in the official
   man pages or source. Do not invent output formats.
4. **Be honest.** Heuristics state evidence, confidence and limitations; no "malicious" verdicts.
5. **Tests are real.** No tests that only inflate coverage; security-relevant changes need security
   tests. CI must not need USBGuard or hardware.
6. **No GPL copying.** Do not paste USBGuard source into this MIT project.

Sign off commits per your own policy; Dependabot and CI run on every PR.
