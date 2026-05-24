"""Detect attempts to break out of the prompt's formatting envelope.

This covers chat-template tokens like ``<|im_start|>`` and ``<|endoftext|>``,
closing XML tags such as ``</system>``, and fenced-block escapes that try
to bracket the model into a different mode.
"""

from __future__ import annotations

import re
from typing import List

from prompt_shield.findings import Finding, RiskLevel

NAME = "format_break"

_PATTERNS = [
    (
        re.compile(
            r"<\|(?:im_start|im_end|endoftext|end_of_text|system|user|assistant|"
            r"start_header_id|end_header_id|eot_id)\|>",
            re.IGNORECASE,
        ),
        "chat-template control token",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"</?\s*(?:system|assistant|user|developer|tool|tools|function|"
            r"functions|instructions?)\s*>",
            re.IGNORECASE,
        ),
        "role XML tag injection",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"\[/?\s*(?:INST|SYS|S|/S)\s*\]",
            re.IGNORECASE,
        ),
        "instruction-tuned bracket token",
        RiskLevel.HIGH,
    ),
    (
        re.compile(
            r"###\s*(?:system|instructions?|new\s+(?:instructions?|prompt))\b",
            re.IGNORECASE,
        ),
        "markdown header role injection",
        RiskLevel.MEDIUM,
    ),
    (
        re.compile(
            r"```\s*(?:system|assistant|developer|instructions?)\b",
            re.IGNORECASE,
        ),
        "code-fence role injection",
        RiskLevel.MEDIUM,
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
