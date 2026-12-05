## Summary
<!-- What changes and why. -->

## Checklist
- [ ] `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest` pass
- [ ] No tool can modify USBGuard devices/policy or run arbitrary commands (read-only boundary kept)
- [ ] Device/policy strings stay out of finding summaries and remediation text
- [ ] New behaviour has tests; docs and CHANGELOG updated
- [ ] No GPL USBGuard source copied
