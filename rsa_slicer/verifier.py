from rsa_slicer.number_theory import mod_pow
from rsa_slicer.prime_generator import is_prime


def verify_factors(n: int, p: int, q: int) -> bool:
    if p <= 1 or q <= 1 or p == q:
        return False
    if not (is_prime(p) and is_prime(q)):
        return False
    return p * q == n


def verify_decryption(c: int, d: int, n: int, expected: int) -> bool:
    if n < 2:
        return False
    if not (0 <= c < n and 0 <= expected < n):
        return False
    if d < 1:
        return False
    return mod_pow(c, d, n) == expected