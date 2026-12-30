"""Small local heuristics. Only category names leave this module."""

import re

LABELS = frozenset(
    {
        "confidential",
        "credentials",
        "financial",
        "health",
        "personal_data",
        "source_code",
    }
)

_PATTERNS = {
    "email": re.compile(
        r"(?<![\w.+-])[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*"
        r"\.[a-z]{2,63}\b",
        re.ASCII | re.IGNORECASE,
    ),
    "credential": re.compile(
        r"""\b(?:(?:api[_-]?key|access[_-]?token|password|client_secret)["']?"""
        r"""\s*[:=]\s*["']?|bearer\s+)[a-z0-9_./+~-]{8,}""",
        re.ASCII | re.IGNORECASE,
    ),
    "private_key_header": re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----"),
}
_CARD = re.compile(
    r"(?<![0-9])(?:[0-9]{13,19}|(?:[0-9]{4}[ -]){3}[0-9]{4}"
    r"|[0-9]{4}[ -][0-9]{6}[ -][0-9]{5})(?![0-9])"
)


def _plausible_card(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if len(set(digits)) == 1:
        return False
    # Luhn checksum. Double alternate digits, counting from the right.
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def inspect(text: str) -> tuple[str, ...]:
    matches = {name for name, pattern in _PATTERNS.items() if pattern.search(text)}
    if any(_plausible_card(m.group()) for m in _CARD.finditer(text)):
        matches.add("payment_card")
    return tuple(sorted(matches))
