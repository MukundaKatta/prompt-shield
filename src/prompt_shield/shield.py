"""High-level ``Shield`` facade.

Combines one or more built-in rules into a single ``check`` /
``sanitize`` API. No external dependencies, no model calls.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence

from prompt_shield.exceptions import ShieldBlocked
from prompt_shield.findings import Finding, RiskLevel, ShieldResult
from prompt_shield.rules import ALL_RULES


_REDACTED_TOKEN = "[REDACTED]"


class Shield:
    """Composable prompt-injection detector.

    Parameters
    ----------
    rules:
        Iterable of rule names. ``None`` (the default) enables every
        built-in rule. Pass a subset to opt out of specific detectors,
        for example ``Shield(rules=["role_override", "secret_extract"])``.
    block_threshold:
        Minimum risk level at which ``sanitize`` raises ``ShieldBlocked``.
        Defaults to ``RiskLevel.HIGH``.
    redact_threshold:
        Minimum risk level at which a finding's span is replaced by
        ``[REDACTED]`` in ``ShieldResult.redacted``. Defaults to
        ``RiskLevel.HIGH``.
    """

    def __init__(
        self,
        rules: Optional[Iterable[str]] = None,
        block_threshold: RiskLevel = RiskLevel.HIGH,
        redact_threshold: RiskLevel = RiskLevel.HIGH,
    ) -> None:
        if rules is None:
            selected = list(ALL_RULES.keys())
        else:
            selected = list(rules)

        unknown = [name for name in selected if name not in ALL_RULES]
        if unknown:
            available = ", ".join(sorted(ALL_RULES))
            raise ValueError(
                f"unknown rule(s): {', '.join(unknown)}. available: {available}"
            )

        self._rule_names: List[str] = selected
        self._scanners = [ALL_RULES[name] for name in selected]
        self.block_threshold = block_threshold
        self.redact_threshold = redact_threshold

    @property
    def rules(self) -> List[str]:
        """Return the active rule names (copy, safe to mutate)."""
        return list(self._rule_names)

    def check(self, text: str) -> ShieldResult:
        """Scan ``text`` and return a ``ShieldResult``.

        The result is always returned; the caller decides what to do
        with HIGH or BLOCK risk. Use ``sanitize`` for an exception-based
        flow.
        """
        if not isinstance(text, str):
            raise TypeError(f"Shield.check expects str, got {type(text).__name__}")

        findings: List[Finding] = []
        for scan in self._scanners:
            findings.extend(scan(text))

        # Stable ordering by span start, then by rule, so output is
        # deterministic across runs and helpful in tests.
        findings.sort(key=lambda f: (f.start, f.rule))

        risk = (
            max((f.risk for f in findings), default=RiskLevel.SAFE)
        )
        redacted = _redact(text, findings, self.redact_threshold)
        return ShieldResult(
            input=text, findings=findings, risk=RiskLevel(risk), redacted=redacted
        )

    def sanitize(self, text: str) -> str:
        """Return a sanitized string or raise ``ShieldBlocked``.

        When risk is below ``block_threshold`` the redacted form is
        returned. At or above ``block_threshold`` a ``ShieldBlocked``
        exception is raised carrying the full ``ShieldResult``.
        """
        result = self.check(text)
        if result.risk >= self.block_threshold:
            raise ShieldBlocked(result)
        return result.redacted


def _redact(
    text: str,
    findings: Sequence[Finding],
    threshold: RiskLevel,
) -> str:
    """Replace finding spans at or above ``threshold`` with ``[REDACTED]``."""
    spans = [
        (f.start, f.end) for f in findings if f.risk >= threshold and f.end > f.start
    ]
    if not spans:
        return text

    # Merge overlapping spans so each region is redacted exactly once.
    spans.sort()
    merged: List[List[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    pieces: List[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            pieces.append(text[cursor:start])
        pieces.append(_REDACTED_TOKEN)
        cursor = end
    if cursor < len(text):
        pieces.append(text[cursor:])
    return "".join(pieces)
