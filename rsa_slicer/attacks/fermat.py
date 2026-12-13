from rsa_slicer.number_theory import isqrt, mod_inverse
from rsa_slicer.rsa_core import decrypt
from rsa_slicer.verifier import verify_factors

DEFAULT_MAX_STEPS = 1_000_000


def validate_fermat_input(n: int, max_steps: int) -> None:
    if n < 3 or n % 2 == 0:
        raise ValueError("n must be an odd integer of at least 3")
    if max_steps < 1:
        raise ValueError("max_steps must be at least 1")


def search_factors(n: int, max_steps: int = DEFAULT_MAX_STEPS) -> tuple[int, int, int]:
    validate_fermat_input(n, max_steps)
    a = isqrt(n)
    if a * a < n:
        a += 1
    for step in range(1, max_steps + 1):
        b_squared = a * a - n
        b = isqrt(b_squared)
        if b * b == b_squared:
            return a - b, a + b, step
        a += 1
    raise ValueError(
        f"Fermat gave up after {max_steps} steps: the factors are not close enough together"
    )


def fermat_factor(n: int, max_steps: int = DEFAULT_MAX_STEPS) -> tuple[int, int]:
    p, q, _ = search_factors(n, max_steps)
    return p, q


def solve(challenge: dict, max_steps: int = DEFAULT_MAX_STEPS) -> dict:
    n, e, c = challenge["n"], challenge["e"], challenge["c"]
    p, q, steps = search_factors(n, max_steps)
    if p == q:
        raise ValueError("n is a perfect square, so its two factors are not distinct")
    if not verify_factors(n, p, q):
        raise ValueError("recovered factors are trivial or do not multiply to n")
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    m = decrypt(c, d, n)
    return {"p": p, "q": q, "d": d, "m": m, "steps": steps}