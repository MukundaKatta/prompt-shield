"""prompt-shield: pattern-based prompt-injection detector for LLM apps."""

from prompt_shield.exceptions import ShieldBlocked
from prompt_shield.findings import Finding, RiskLevel, ShieldResult
from prompt_shield.shield import Shield

__all__ = [
    "Finding",
    "RiskLevel",
    "Shield",
    "ShieldBlocked",
    "ShieldResult",
]

__version__ = "0.1.0"
