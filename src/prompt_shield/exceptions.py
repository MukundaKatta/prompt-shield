"""Exceptions raised by prompt-shield."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from prompt_shield.findings import ShieldResult


class ShieldBlocked(Exception):
    """Raised by ``Shield.sanitize`` when input is judged HIGH or BLOCK risk.

    Carries the underlying ``ShieldResult`` so callers can inspect findings.
    """

    def __init__(self, result: "ShieldResult") -> None:
        self.result = result
        messages = "; ".join(f.message for f in result.findings) or "high-risk input"
        super().__init__(f"prompt-shield blocked input: {messages}")
