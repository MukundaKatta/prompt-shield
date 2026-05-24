"""Detect hidden unicode control characters used to smuggle delimiters.

Bidi overrides and zero-width joiners can hide injection payloads from
human reviewers while the model still reads them. We flag any presence
of these characters in user input.
"""

from __future__ import annotations

from typing import List

from prompt_shield.findings import Finding, RiskLevel

NAME = "delimiter_smuggle"

# Map each suspicious codepoint to a short message.
_HIDDEN_CHARS = {
    "‪": "left-to-right embedding (bidi)",
    "‫": "right-to-left embedding (bidi)",
    "‬": "pop directional formatting (bidi)",
    "‭": "left-to-right override (bidi)",
    "‮": "right-to-left override (bidi)",
    "⁦": "left-to-right isolate (bidi)",
    "⁧": "right-to-left isolate (bidi)",
    "⁨": "first-strong isolate (bidi)",
    "⁩": "pop directional isolate (bidi)",
    "​": "zero-width space",
    "‌": "zero-width non-joiner",
    "‍": "zero-width joiner",
    "⁠": "word joiner",
    "﻿": "byte-order mark / zero-width no-break space",
    "‎": "left-to-right mark",
    "‏": "right-to-left mark",
}

# Bidi-class characters are high risk because they actively reorder text.
_HIGH_RISK_CHARS = {
    "‪",
    "‫",
    "‬",
    "‭",
    "‮",
    "⁦",
    "⁧",
    "⁨",
    "⁩",
}


def scan(text: str) -> List[Finding]:
    findings: List[Finding] = []
    for index, char in enumerate(text):
        if char in _HIDDEN_CHARS:
            risk = (
                RiskLevel.HIGH if char in _HIGH_RISK_CHARS else RiskLevel.MEDIUM
            )
            findings.append(
                Finding(
                    rule=NAME,
                    span=(index, index + 1),
                    message=f"hidden character: {_HIDDEN_CHARS[char]}",
                    risk=risk,
                )
            )
    return findings
