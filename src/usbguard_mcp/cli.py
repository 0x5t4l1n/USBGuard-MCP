"""Command-line entry point. STDIO only: protocol on stdout, logs on stderr."""

import argparse
import logging
import sys
from collections.abc import Sequence

from pydantic import ValidationError

from . import __version__
from .config import Config

SCENARIOS = ("normal", "empty", "malformed", "disconnected", "unavailable", "denied", "variations")


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="usbguard-mcp",
        description="Read-only USBGuard MCP server (STDIO). Not affiliated with USBGuard.",
    )
    parser.add_argument("--version", action="version", version=f"usbguard-mcp {__version__}")
    parser.add_argument(
        "--mock",
        action="store_true",
        help="use synthetic test data instead of USBGuard (explicit opt-in)",
    )
    parser.add_argument("--scenario", choices=SCENARIOS, help="mock scenario (requires --mock)")
    parser.add_argument(
        "--log-level", default="WARNING", choices=("DEBUG", "INFO", "WARNING", "ERROR")
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    args = parse(argv)
    logging.basicConfig(
        stream=sys.stderr,
        level=args.log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.scenario and not args.mock:
        sys.exit("usbguard-mcp: --scenario requires --mock")
    try:
        config = Config.from_env()
        if args.mock:
            config = config.model_copy(
                update={"backend": "mock", "scenario": args.scenario or config.scenario}
            )
    except ValidationError as exc:
        sys.exit(f"usbguard-mcp: invalid USBGUARD_MCP_* environment: {exc.error_count()} error(s)")
    from .server import build_server  # deferred so --version/--help start instantly

    try:
        build_server(config).run(transport="stdio", show_banner=False)
    except KeyboardInterrupt:
        sys.exit(130)
