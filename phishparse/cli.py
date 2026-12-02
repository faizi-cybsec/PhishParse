"""Command-line interface for PhishParse."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from phishparse import __version__
from phishparse.parse import parse_eml_file
from phishparse.report import render_html, render_json, render_terminal
from phishparse.verdict import triage_message

_VERDICT_LEVELS = {
    "clean": 0,
    "inconclusive": 0,
    "suspicious": 1,
    "likely_phishing": 2,
    "likely-phishing": 2,
}


def _verdict_rank(label: str) -> int:
    key = label.strip().lower().replace(" ", "_")
    return _VERDICT_LEVELS.get(key, 0)


def build_parser() -> argparse.ArgumentParser:
    """Create the argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog="phishparse",
        description="Feed it an .eml, get a triage verdict — before the user clicks.",
    )
    parser.add_argument(
        "--version", action="version", version=f"phishparse {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command")

    triage_p = subparsers.add_parser(
        "triage", help="Triage a saved .eml file offline."
    )
    triage_p.add_argument("eml_path", help="Path to the .eml file to triage.")
    triage_p.add_argument(
        "--format",
        choices=["terminal", "html", "json"],
        default="terminal",
        help="Output format (default: terminal).",
    )
    triage_p.add_argument(
        "--output",
        "-o",
        help="Write report to a file instead of stdout.",
    )
    triage_p.add_argument(
        "--fail-on",
        choices=["clean", "suspicious", "likely-phishing", "likely_phishing"],
        default=None,
        help="Exit with code 1 if verdict is at or above this level.",
    )
    triage_p.add_argument(
        "--show-body",
        action="store_true",
        help="Opt-in: print the decoded text body (defanged).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning exit codes 0, 1, or 2."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        return 2

    if args.command != "triage":
        parser.print_help()
        return 2

    eml_file = Path(args.eml_path)
    if not eml_file.is_file():
        print(f"Error: .eml file not found: {eml_file}", file=sys.stderr)
        return 2

    try:
        msg = parse_eml_file(eml_file)
    except OSError as exc:
        print(f"Error reading file '{eml_file}': {exc}", file=sys.stderr)
        return 2

    verdict, _, iocs = triage_message(msg)

    if args.format == "json":
        rendered = render_json(msg, verdict, iocs)
    elif args.format == "html":
        rendered = render_html(msg, verdict, iocs)
    else:
        rendered = render_terminal(msg, verdict, iocs, show_body=args.show_body)

    if args.output:
        out_path = Path(args.output)
        try:
            out_path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output '{out_path}': {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if args.fail_on:
        threshold = _VERDICT_LEVELS[args.fail_on.lower()]
        if _verdict_rank(verdict.label) >= threshold:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
