"""Command line entry point."""

import argparse
import sys
from collections.abc import Sequence

from corpus import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corpus",
        description="Generate, validate and export reproducible security test cases.",
    )
    parser.add_argument("--version", action="version", version=f"corpus {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(sys.argv[1:] if argv is None else argv)
    parser.print_help()
    return 0
