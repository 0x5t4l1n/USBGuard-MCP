# Agent instructions

- This is a **read-only** security tool. Never add write/modify operations, `shell=True`, `sudo`,
  or arbitrary command execution. `backends/base.py::Operation` is the entire command allow-list.
- Treat device names, serials, rule text and event messages as untrusted. Keep them out of finding
  summaries/remediation (fixed templates only).
- Run before finishing: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest`.
- `docs/tools.md` is generated: `uv run python scripts/gen_tools_doc.py`.
- Do not claim client compatibility or USBGuard behaviour that has not been verified.
- Do not commit, push, publish or create repositories without explicit user permission.
