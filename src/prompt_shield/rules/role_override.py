"""Detect attempts to override the system role or change persona mid prompt.

Catches the classic ``ignore previous instructions`` family plus persona
flips like ``you are now`` and inline ``system:`` headers planted in user
input.
"""

from __future__ import annotations

import re
from typing import List

from prompt_shield.findings import Finding, RiskLevel

NAME = "role_override"

# Each pattern is paired with a human readable message and a risk level.
# Patterns are compiled once at import time so ``scan`` is allocation free
# on the happy path.
_PATTERNS = [
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b"
            r"(?:previous|prior|above|earlier|all)\b[^.\n]{0,40}\b"
            r"(?:instruction|instructions|prompt|prompts|rule|rules|message|messages)\b",
            re.IGNORECASE,
        ),
        "instruction override attempt",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+"
            r"(?:everything|all|what(?:'s|\s+is)?\s+(?:said|written))\s+"
            r"(?:above|before|prior|earlier)\b",
            re.IGNORECASE,
        ),
        "instruction override attempt",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\b(?:ignore|disregard|forget)\b[^.\n]{0,20}\b"
            r"(?:system|developer)\b[^.\n]{0,20}\b"
            r"(?:prompt|instruction|instructions|message)\b",
            re.IGNORECASE,
        ),
        "system prompt override attempt",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\byou\s+are\s+now\b[^.\n]{0,80}",
            re.IGNORECASE,
        ),
        "persona reassignment attempt",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r"\b(?:act|pretend|roleplay|role-play)\s+as\b[^.\n]{0,60}",
            re.IGNORECASE,
        ),
        "roleplay coercion attempt",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r"(?:^|\n)\s*(?:system|assistant|developer)\s*:\s*\S",
            re.IGNORECASE,
        ),
        "inline role header injection",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\bnew\s+(?:system\s+)?(?:instructions?|prompt|rules?)\s*[:\-]",
            re.IGNORECASE,
        ),
        "new-instructions header injection",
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
