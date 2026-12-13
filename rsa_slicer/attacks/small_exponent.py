from rsa_slicer.number_theory import iroot
from rsa_slicer.rsa_core import validate_modulus, validate_public_exponent


def solve(challenge: dict) -> dict:
    n, e, c = challenge["n"], challenge["e"], challenge["c"]
    validate_modulus(n)
    validate_public_exponent(e)
    if not 0 <= c < n:
        raise ValueError("ciphertext c must satisfy 0 <= c < n")
    m = iroot(c, e)
    if m**e != c:
        raise ValueError("small exponent attack failed: c is not an exact e-th power")
    return {"m": m}