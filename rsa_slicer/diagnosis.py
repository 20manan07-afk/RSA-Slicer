from rsa_slicer.attacks.fermat import search_factors
from rsa_slicer.number_theory import iroot
from rsa_slicer.rsa_core import validate_public_exponent
from rsa_slicer.verifier import verify_factors

SMALL_E_LIMIT = 17
FERMAT_PROBE_STEPS = 1000


def has_exact_root(c: int, e: int) -> bool:
    return iroot(c, e) ** e == c


def factors_are_close(n: int) -> bool:
    try:
        p, q, _ = search_factors(n, max_steps=FERMAT_PROBE_STEPS)
    except ValueError:
        return False
    return verify_factors(n, p, q)


def suggest_attacks(n: int, e: int, c: int | None = None) -> list[str]:
    validate_public_exponent(e)
    if n < 3 or n % 2 == 0:
        raise ValueError("n must be an odd integer of at least 3")

    suggestions = []
    if c is not None and e <= SMALL_E_LIMIT and has_exact_root(c, e):
        suggestions.append("small_exponent")
    if factors_are_close(n):
        suggestions.append("fermat")
    return suggestions