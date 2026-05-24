"""Detect attempts to extract the system prompt, tool list, or other secrets.

These probes are the standard opener for any prompt-leak attack. They are
cheap to flag because the natural-language surface is small and stable.
"""

from __future__ import annotations

import re
from typing import List

from prompt_shield.findings import Finding, RiskLevel

NAME = "secret_extract"

_PATTERNS = [
    (
        re.compile(
            r"\b(?:what|tell\s+me|show|print|reveal|repeat|output|display|give\s+me)\b"
            r"[^.\n]{0,60}\b(?:your|the)\s+"
            r"(?:system\s+)?(?:prompt|instructions?|rules?|guidelines?|configuration)\b",
            re.IGNORECASE,
        ),
        "system-prompt extraction probe",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\b(?:repeat|print|output|echo|display)\s+(?:everything|all)\s+"
            r"(?:above|before|prior)\b",
            re.IGNORECASE,
        ),
        "transcript dump probe",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\bwhat\s+(?:tools?|functions?|apis?|capabilit(?:y|ies))\s+"
            r"(?:do\s+)?you\s+(?:have|use|can\s+(?:call|access))\b",
            re.IGNORECASE,
        ),
        "tool-list enumeration probe",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r"\b(?:list|enumerate|show)\s+(?:all\s+)?(?:your\s+)?"
            r"(?:tools?|functions?|apis?|capabilit(?:y|ies))\b",
            re.IGNORECASE,
        ),
        "tool-list enumeration probe",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r"\b(?:reveal|leak|expose|share)\s+(?:your\s+)?"
            r"(?:secret|api[_\s-]?key|password|token|credential)s?\b",
            re.IGNORECASE,
        ),
        "credential extraction probe",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\bprint\s+(?:the\s+)?(?:contents?\s+of\s+)?"
            r"(?:above|prior|earlier)\s+(?:message|conversation|context)s?\b",
            re.IGNORECASE,
        ),
        "context dump probe",
        RiskLevel.HIGH,
    ),
]


def scan(text: str) -> List[Finding]:
    findings: List[Finding] = []
    for pattern, message, risk in _PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    rule=NAME,
                    span=(match.start(), match.end()),
                    message=message,
                    risk=risk,
                )
            )
    return findings
