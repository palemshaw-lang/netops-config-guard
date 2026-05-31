from __future__ import annotations

import argparse
from pathlib import Path

from .report import render_report, summarize_diff
from .rules import redact_config, scan_config


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def cmd_scan(args: argparse.Namespace) -> int:
    content = read_text(args.file)
    findings = scan_config(content)
    if not findings:
        print("No findings.")
        return 0

    for finding in findings:
        print(f"{args.file}:{finding.line} [{finding.severity}] {finding.rule}: {finding.message}")
    return 1 if any(f.severity in {"critical", "high"} for f in findings) else 0


def cmd_redact(args: argparse.Namespace) -> int:
    content = read_text(args.file)
    redacted = redact_config(content)
    if args.output:
        args.output.write_text(redacted, encoding="utf-8")
    else:
        print(redacted, end="")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    content = read_text(args.file)
    report = render_report(str(args.file), scan_config(content))
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report, end="")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    old_content = read_text(args.old)
    new_content = read_text(args.new)
    print(summarize_diff(old_content, new_content, str(args.old), str(args.new)), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netops-config-guard")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a configuration file for risky patterns")
    scan.add_argument("file", type=Path)
    scan.set_defaults(func=cmd_scan)

    redact = sub.add_parser("redact", help="redact secrets from a configuration file")
    redact.add_argument("file", type=Path)
    redact.add_argument("--output", "-o", type=Path)
    redact.set_defaults(func=cmd_redact)

    report = sub.add_parser("report", help="generate a Markdown audit report")
    report.add_argument("file", type=Path)
    report.add_argument("--output", "-o", type=Path)
    report.set_defaults(func=cmd_report)

    diff = sub.add_parser("diff", help="show a unified diff for two configuration files")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    diff.set_defaults(func=cmd_diff)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
