from rsa_slicer.number_theory import iroot


def solve(challenge: dict) -> dict:
    e, c = challenge["e"], challenge["c"]
    if e < 1:
        raise ValueError("e must be positive")
    m = iroot(c, e)
    if m**e != c:
        raise ValueError("small exponent attack failed: c is not an exact e-th power")
    return {"m": m}