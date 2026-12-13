import pytest

from rsa_slicer.attacks.small_exponent import solve
from rsa_slicer.key_generator import generate_small_exponent_challenge


def test_solve_recovers_message():
    challenge = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert solve(challenge) == {"m": 42}


def test_solve_recovers_message_with_exponent_five():
    challenge = generate_small_exponent_challenge(bits=64, e=5, message=7)
    assert solve(challenge)["m"] == 7


def test_solve_recovers_zero_message():
    assert solve({"n": 3233, "e": 3, "c": 0}) == {"m": 0}


def test_solve_fails_when_c_is_not_exact_power():
    with pytest.raises(ValueError, match="not an exact"):
        solve({"n": 3233, "e": 3, "c": 2790})


def test_solve_rejects_invalid_modulus():
    with pytest.raises(ValueError):
        solve({"n": 1, "e": 3, "c": 8})


def test_solve_rejects_exponent_one():
    with pytest.raises(ValueError):
        solve({"n": 3233, "e": 1, "c": 8})


def test_solve_rejects_even_exponent():
    with pytest.raises(ValueError):
        solve({"n": 3233, "e": 4, "c": 16})


def test_solve_rejects_negative_ciphertext():
    with pytest.raises(ValueError, match="0 <= c < n"):
        solve({"n": 3233, "e": 3, "c": -8})


def test_solve_rejects_ciphertext_equal_to_modulus():
    with pytest.raises(ValueError, match="0 <= c < n"):
        solve({"n": 3233, "e": 3, "c": 3233})