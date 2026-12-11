"""Format attack results for display."""


def format_result(attack: str, result: dict, elapsed: float) -> str:
    """Return a readable summary of one attack's result."""
    lines = [
        f"Attack used:       {attack}",
        f"Time taken:        {elapsed:.3f} s",
        f"Recovered message: {result['m']}",
        f"Factors:           p = {result['p']}, q = {result['q']}",
    ]
    return "\n".join(lines)