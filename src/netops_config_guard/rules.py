from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Finding:
    line: int
    rule: str
    severity: str
    message: str
    text: str


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    message: str
    pattern: re.Pattern[str]


RULES: tuple[Rule, ...] = (
    Rule(
        "plaintext-password",
        "high",
        "Possible plaintext password or shared secret.",
        re.compile(r"\b(password|secret|key)\b\s+(\d\s+)?\S+", re.IGNORECASE),
    ),
    Rule(
        "snmp-community",
        "high",
        "SNMP community string may expose device management access.",
        re.compile(r"\bsnmp-server\s+community\s+\S+", re.IGNORECASE),
    ),
    Rule(
        "telnet-enabled",
        "medium",
        "Telnet appears to be enabled or allowed.",
        re.compile(r"\b(telnet|transport\s+input\s+.*telnet)\b", re.IGNORECASE),
    ),
    Rule(
        "http-enabled",
        "medium",
        "Insecure HTTP management service may be enabled.",
        re.compile(r"\b(ip\s+http\s+server|http\s+server\s+enable)\b", re.IGNORECASE),
    ),
    Rule(
        "permit-any-any",
        "medium",
        "ACL rule may allow overly broad traffic.",
        re.compile(r"\bpermit\s+ip\s+any\s+any\b", re.IGNORECASE),
    ),
    Rule(
        "private-key-marker",
        "critical",
        "Private key material appears to be present.",
        re.compile(r"-----BEGIN .*PRIVATE KEY-----", re.IGNORECASE),
    ),
)


REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(\b(password|secret|key)\b\s+(?:\d\s+)?)(\S+)", re.IGNORECASE),
    re.compile(r"(\bsnmp-server\s+community\s+)(\S+)", re.IGNORECASE),
    re.compile(r"(-----BEGIN .*PRIVATE KEY-----)(.*?)(-----END .*PRIVATE KEY-----)", re.IGNORECASE | re.DOTALL),
)


def scan_config(content: str, rules: Iterable[Rule] = RULES) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        for rule in rules:
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        line=line_no,
                        rule=rule.name,
                        severity=rule.severity,
                        message=rule.message,
                        text=line.strip(),
                    )
                )
    return findings


def redact_config(content: str) -> str:
    redacted = content
    redacted = REDACTION_PATTERNS[0].sub(r"\1<redacted>", redacted)
    redacted = REDACTION_PATTERNS[1].sub(r"\1<redacted>", redacted)
    redacted = REDACTION_PATTERNS[2].sub(r"\1\n<redacted-private-key>\n\3", redacted)
    return redacted
