# Third-party notices

USBGuard-MCP is MIT-licensed and independent of the USBGuard project. It is not affiliated with
or endorsed by USBGuard.

## USBGuard (GPL-2.0-or-later)
USBGuard-MCP **does not copy, link or vendor any USBGuard source code**. It only executes the
separately installed `usbguard` command-line program as a subprocess and parses its text output.
The format knowledge comes from USBGuard's public documentation (`usbguard-rules.conf(5)`,
`usbguard-daemon.conf(5)`, `usbguard(1)`). USBGuard: <https://github.com/USBGuard/usbguard>.

## Python dependencies: audit of 2026-12-06

Scope: the 63 packages in the locked **runtime** closure (`uv export --no-dev`, from `uv.lock`),
licence taken from each installed package's metadata. 61 were inspected; two are platform-specific
and were not installed on the audit host (`pywin32`, Windows only; `httpx2-jsfetch`, browser/WASM
only), so their licences are **not verified**.

| Licence (SPDX as declared) | Packages |
|---|---|
| MIT / MIT-0 | annotated-types, anyio, attrs, beartype, cachetools, cffi, docstring_parser, exceptiongroup, h11, jsonref, jsonschema, jsonschema-specifications, markdown-it-py, mcp, mcp-types, mdurl, openapi-pydantic, platformdirs, pydantic, pydantic-settings, pydantic_core, PyJWT, PyYAML, referencing, rich, rich-rst, rpds-py, truststore, typing-inspection, uncalled-for, watchfiles |
| Apache-2.0 | aiofile, caio, cyclopts, fastmcp, fastmcp-slim, jsonschema-path, opentelemetry-api, pathable, py-key-value-aio, python-multipart |
| BSD-2/3-Clause, BSD | click, httpcore2, httpx2, idna, joserfc, pycparser, Pygments, pyperclip, python-dotenv, sse-starlette, starlette, uvicorn, websockets |
| Dual: Apache-2.0 OR BSD-3-Clause / OR BSD-2-Clause | cryptography, packaging |
| ISC | dnspython, griffelib |
| PSF-2.0 | typing_extensions |
| Unlicense | email-validator |
| **MPL-2.0** (weak, file-level copyleft) | certifi |

Findings:
- **No GPL, LGPL or AGPL** package is in the runtime closure.
- **certifi (MPL-2.0)** is the only copyleft-style licence. It is used unmodified; if you ever bundle
  it (container, PyInstaller, zipapp), keep its licence text and make its source available, and do
  not modify its files without publishing those changes.
- Apache-2.0 packages require their licence and NOTICE files when redistributed in a bundle.
- **USBGuard-MCP's own wheel/sdist bundle none of these**; pip/uv installs them from PyPI, so
  publishing the wheel creates no redistribution obligation beyond this project's MIT licence.
  Obligations apply only if you ship a bundled artifact (then include each licence text).
- Dev-only tools (pytest, ruff, mypy, pip-audit, coverage) are not shipped and were not audited.
- Licence strings come from package metadata, which can be wrong or missing (markdown-it-py,
  mdurl and exceptiongroup declare MIT only via classifiers). This is a metadata audit, not legal
  advice; re-run it at every release because `uv.lock` changes.
