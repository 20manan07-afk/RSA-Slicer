"""Read RSA challenge files written as 'name = value' lines."""

from pathlib import Path

REQUIRED_FIELDS = ("n", "e", "c")


def parse_challenge(text: str) -> dict[str, int]:
    """Parse challenge text into a dict of whole numbers, e.g. {'n': 3233, 'e': 17, 'c': 2790}."""
    values = {}
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            raise ValueError(f"line {line_number}: expected 'name = value'")
        name, value = (part.strip() for part in line.split("=", 1))
        if not name:
            raise ValueError(f"line {line_number}: missing name before '='")
        try:
            values[name] = int(value)
        except ValueError:
            raise ValueError(f"line {line_number}: '{value}' is not a whole number") from None
    missing = [field for field in REQUIRED_FIELDS if field not in values]
    if missing:
        raise ValueError("missing fields: " + ", ".join(missing))
    return values


def load_challenge(path) -> dict[str, int]:
    """Read a challenge file from disk and parse it."""
    return parse_challenge(Path(path).read_text(encoding="utf-8"))