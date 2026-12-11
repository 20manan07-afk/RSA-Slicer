import pytest

from rsa_slicer.attacks.fermat import fermat_factor, solve
from rsa_slicer.key_generator import generate_close_primes_challenge


def test_fermat_factor_small_example():
    assert sorted(fermat_factor(3233)) == [53, 61]


def test_fermat_factor_gives_up_when_no_steps_allowed():
    with pytest.raises(ValueError):
        fermat_factor(3233, max_steps=0)


def test_solve_recovers_message_from_close_primes_challenge():
    challenge = generate_close_primes_challenge(bits=64, message=42)
    result = solve(challenge)
    assert result["m"] == 42
    assert {result["p"], result["q"]} == {challenge["p"], challenge["q"]}