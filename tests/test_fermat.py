import pytest

from rsa_slicer.attacks.fermat import fermat_factor, search_factors, solve
from rsa_slicer.key_generator import generate_close_primes_challenge


def test_fermat_factor_small_example():
    assert sorted(fermat_factor(3233)) == [53, 61]


def test_fermat_factor_close_primes():
    assert sorted(fermat_factor(101 * 103)) == [101, 103]


def test_search_factors_counts_steps():
    p, q, steps = search_factors(3233)
    assert sorted((p, q)) == [53, 61]
    assert steps == 1


def test_fermat_factor_gives_up_when_no_steps_allowed():
    with pytest.raises(ValueError):
        fermat_factor(3233, max_steps=0)


def test_fermat_rejects_negative_max_steps():
    with pytest.raises(ValueError):
        fermat_factor(3233, max_steps=-1)


def test_fermat_rejects_even_n():
    with pytest.raises(ValueError):
        fermat_factor(3234)


def test_fermat_rejects_n_below_three():
    with pytest.raises(ValueError):
        fermat_factor(1)


def test_fermat_reports_iteration_limit_clearly():
    with pytest.raises(ValueError, match="gave up after 1000 steps"):
        fermat_factor(3 * 1000003, max_steps=1000)


def test_solve_recovers_message_from_close_primes_challenge():
    challenge = generate_close_primes_challenge(bits=64, message=42)
    result = solve(challenge)
    assert result["m"] == 42
    assert {result["p"], result["q"]} == {challenge["p"], challenge["q"]}
    assert result["steps"] >= 1


def test_solve_rejects_perfect_square_modulus():
    with pytest.raises(ValueError, match="perfect square"):
        solve({"n": 101 * 101, "e": 3, "c": 5})