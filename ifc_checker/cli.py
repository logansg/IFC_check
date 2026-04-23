from __future__ import annotations

import argparse
import sys

from .analyzer import AnalysisError, UnsupportedSyntaxError, analyze_file
from .policy import PolicyError, load_policy
from .report import format_violation


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ifc_checker")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="analyze a Python program against a lattice policy")
    check.add_argument("policy", help="path to a JSON policy file")
    check.add_argument("program", help="path to the Python program to analyze")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "check":
        parser.error(f"unknown command {args.command!r}")

    try:
        policy = load_policy(args.policy)
        violations = analyze_file(policy, args.program)
    except PolicyError as exc:
        print(f"Policy error: {exc}", file=sys.stderr)
        return 2
    except (AnalysisError, UnsupportedSyntaxError) as exc:
        print(f"Analysis error: {exc}", file=sys.stderr)
        return 2

    if violations:
        print(f"Found {len(violations)} violation(s):")
        for violation in violations:
            print()
            print(format_violation(violation))
        return 1

    print("No violations found.")
    return 0
