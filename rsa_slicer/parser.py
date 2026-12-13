from pathlib import Path

from rsa_slicer.rsa_core import validate_public_exponent

REQUIRED_FIELDS = ("n", "e", "c")


def parse_challenge(text: str) -> dict[str, int]:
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
        if name in values:
            raise ValueError(f"line {line_number}: duplicate field '{name}'")
        try:
            values[name] = int(value)
        except ValueError:
            raise ValueError(f"line {line_number}: '{value}' is not a whole number") from None

    missing = [field for field in REQUIRED_FIELDS if field not in values]
    if missing:
        raise ValueError("missing fields: " + ", ".join(missing))
    validate_values(values)
    return values


def validate_values(values: dict[str, int]) -> None:
    n, e, c = values["n"], values["e"], values["c"]
    if n < 3:
        raise ValueError("n must be at least 3")
    validate_public_exponent(e)
    if not 1 <= c < n:
        raise ValueError("ciphertext c must be between 1 and n - 1")


def load_challenge(path) -> dict[str, int]:
    return parse_challenge(Path(path).read_text(encoding="utf-8"))