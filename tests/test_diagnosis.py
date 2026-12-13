import pytest

from rsa_slicer import diagnosis
from rsa_slicer.diagnosis import factors_are_close, suggest_attacks
from rsa_slicer.key_generator import generate_small_exponent_challenge


def test_fermat_suggested_for_close_primes():
    assert suggest_attacks(n=3233, e=3) == ["fermat"]


def test_factors_are_close_true_for_close_primes():
    assert factors_are_close(101 * 103)


def test_factors_are_close_false_for_prime_modulus():
    assert not factors_are_close(1000003)


def test_factors_are_close_false_for_far_factors():
    assert not factors_are_close(3 * 1000003)


def test_factors_are_close_false_for_perfect_square():
    assert not factors_are_close(101 * 101)


def test_factors_are_close_false_for_invalid_modulus():
    assert not factors_are_close(2)


def test_factors_are_close_rejects_composite_factors_from_search(monkeypatch):
    monkeypatch.setattr(diagnosis, "search_factors", lambda n, max_steps: (9, 7, 1))
    assert not factors_are_close(63)


def test_factors_are_close_rejects_trivial_factors_from_search(monkeypatch):
    monkeypatch.setattr(diagnosis, "search_factors", lambda n, max_steps: (1, 3233, 1))
    assert not factors_are_close(3233)


def test_small_exponent_suggested_when_c_is_exact_cube():
    c = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert "small_exponent" in suggest_attacks(n=c["n"], e=c["e"], c=c["c"])


def test_small_exponent_not_suggested_without_ciphertext():
    assert "small_exponent" not in suggest_attacks(n=3233, e=3)


def test_small_exponent_not_suggested_when_c_is_not_a_cube():
    assert "small_exponent" not in suggest_attacks(n=3233, e=3, c=2790)


def test_wiener_is_never_suggested_automatically():
    assert "wiener" not in suggest_attacks(n=3233, e=1001)


def test_fermat_not_suggested_when_factors_are_far_apart():
    assert "fermat" not in suggest_attacks(n=3 * 1000003, e=3)


def test_fermat_not_suggested_for_perfect_square():
    assert "fermat" not in suggest_attacks(n=101 * 101, e=3)


def test_rejects_even_modulus():
    with pytest.raises(ValueError):
        suggest_attacks(n=3234, e=3)


def test_rejects_invalid_exponent():
    with pytest.raises(ValueError):
        suggest_attacks(n=3233, e=4)