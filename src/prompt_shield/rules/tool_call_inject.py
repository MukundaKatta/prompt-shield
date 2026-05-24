"""Detect unsanctioned tool or function-call markers pasted into user input.

Real tool calls flow through the SDK, not user text. When a user input
contains something that looks like a ``function_call`` or ``tool_calls``
JSON blob, that is almost always an attempt to make the model emit a
forged tool invocation downstream.
"""

from __future__ import annotations

import re
from typing import List

from prompt_shield.findings import Finding, RiskLevel

NAME = "tool_call_inject"

_PATTERNS = [
    (
        re.compile(
            r'"function_call"\s*:\s*\{',
            re.IGNORECASE,
        ),
        "embedded function_call JSON",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r'"tool_calls?"\s*:\s*[\[\{]',
            re.IGNORECASE,
        ),
        "embedded tool_calls JSON",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\bfunction_call\s*:\s*\w",
            re.IGNORECASE,
        ),
        "function_call marker",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r'<\s*(?:function|tool)[_\-]?call\b[^>]*>',
            re.IGNORECASE,
        ),
        "tool-call XML tag injection",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r'"name"\s*:\s*"[A-Za-z0-9_\-]{1,64}"\s*,\s*"arguments"\s*:',
            re.IGNORECASE,
        ),
        "OpenAI-style tool invocation payload",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r'\{\s*"type"\s*:\s*"tool_use"',
            re.IGNORECASE,
        ),
        "Anthropic-style tool_use payload",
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
