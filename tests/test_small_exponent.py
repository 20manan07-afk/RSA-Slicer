import pytest

from rsa_slicer.attacks.small_exponent import solve
from rsa_slicer.key_generator import generate_small_exponent_challenge


def test_solve_recovers_message():
    challenge = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert solve(challenge) == {"m": 42}


def test_solve_recovers_message_with_exponent_five():
    challenge = generate_small_exponent_challenge(bits=64, e=5, message=7)
    assert solve(challenge)["m"] == 7


def test_solve_fails_when_c_is_not_exact_power():
    with pytest.raises(ValueError, match="not an exact"):
        solve({"n": 3233, "e": 3, "c": 2790})


def test_solve_rejects_non_positive_exponent():
    with pytest.raises(ValueError):
        solve({"n": 3233, "e": 0, "c": 8})