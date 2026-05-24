"""Built-in detection rules.

Each rule module exposes:

- ``NAME``: short stable identifier used in ``Shield(rules=[...])``.
- ``scan(text: str) -> list[Finding]``: pure function over the input string.

Rules are intentionally pattern based. They do not call any model and have no
runtime dependencies beyond the Python standard library.
"""

from prompt_shield.rules import (
    delimiter_smuggle,
    format_break,
    role_override,
    secret_extract,
    tool_call_inject,
)

ALL_RULES = {
    role_override.NAME: role_override.scan,
    tool_call_inject.NAME: tool_call_inject.scan,
    secret_extract.NAME: secret_extract.scan,
    format_break.NAME: format_break.scan,
    delimiter_smuggle.NAME: delimiter_smuggle.scan,
}

__all__ = ["ALL_RULES"]
