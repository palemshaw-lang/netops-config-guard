from __future__ import annotations

import difflib
from collections import Counter

from .rules import Finding


def render_report(path: str, findings: list[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    lines = [
        "# NetOps Config Guard Report",
        "",
        f"File: `{path}`",
        "",
        "## Summary",
        "",
        f"- Total findings: {len(findings)}",
        f"- Critical: {counts.get('critical', 0)}",
        f"- High: {counts.get('high', 0)}",
        f"- Medium: {counts.get('medium', 0)}",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    for finding in findings:
        lines.extend(
            [
                f"### Line {finding.line}: {finding.rule}",
                "",
                f"- Severity: `{finding.severity}`",
                f"- Message: {finding.message}",
                f"- Text: `{finding.text}`",
                "",
            ]
        )
    return "\n".join(lines)


def summarize_diff(old_content: str, new_content: str, old_name: str = "old", new_name: str = "new") -> str:
    diff = difflib.unified_diff(
        old_content.splitlines(),
        new_content.splitlines(),
        fromfile=old_name,
        tofile=new_name,
        lineterm="",
    )
    return "\n".join(diff) + "\n"
