"""Suggest which attacks to try first, based on the public values of a challenge."""

SMALL_E_LIMIT = 17


def suggest_attacks(n: int, e: int) -> list[str]:
    """Return attack names to try, most likely first."""
    suggestions = []
    if e <= SMALL_E_LIMIT:
        suggestions.append("small_exponent")
    if e * e > n:
        suggestions.append("wiener")
    if not suggestions:
        suggestions.append("fermat")
    return suggestions