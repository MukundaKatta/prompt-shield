"""Data types used by prompt-shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import List, Tuple


class RiskLevel(IntEnum):
    """Ordered risk levels. Higher value means higher risk."""

    SAFE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    BLOCK = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass(frozen=True)
class Finding:
    """A single rule hit inside an input string.

    ``span`` is a ``(start, end)`` index pair into the original input.
    ``risk`` is the contribution this finding makes to the overall risk score.
    """

    rule: str
    span: Tuple[int, int]
    message: str
    risk: RiskLevel = RiskLevel.MEDIUM

    @property
    def start(self) -> int:
        return self.span[0]

    @property
    def end(self) -> int:
        return self.span[1]


@dataclass(frozen=True)
class ShieldResult:
    """Output of ``Shield.check``.

    ``risk`` is the maximum risk across all findings, or SAFE when empty.
    ``redacted`` replaces HIGH and BLOCK risk spans with ``[REDACTED]``.
    """

    input: str
    findings: List[Finding] = field(default_factory=list)
    risk: RiskLevel = RiskLevel.SAFE
    redacted: str = ""

    @property
    def is_safe(self) -> bool:
        return self.risk == RiskLevel.SAFE

    @property
    def is_blocked(self) -> bool:
        return self.risk >= RiskLevel.HIGH
