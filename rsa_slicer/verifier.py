"""Check that a recovered key or factor really solves the challenge."""


def verify_factors(n: int, p: int, q: int) -> bool:
    """Return True if p and q are both greater than 1 and multiply to n."""
    return p > 1 and q > 1 and p * q == n


def verify_decryption(c: int, d: int, n: int, expected: int) -> bool:
    """Return True if decrypting c with d modulo n gives the expected message."""
    return pow(c, d, n) == expected