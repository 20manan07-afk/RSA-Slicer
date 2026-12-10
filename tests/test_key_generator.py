import pytest

from rsa_slicer.key_generator import generate_challenge


def test_challenge_has_all_fields():
    c = generate_challenge(bits=64)
    assert set(c) == {"n", "e", "c", "p", "q", "d", "m"}


def test_challenge_decrypts_to_message():
    c = generate_challenge(bits=64, message=42)
    assert pow(c["c"], c["d"], c["n"]) == 42


def test_challenge_rejects_message_too_large():
    with pytest.raises(ValueError):
        generate_challenge(bits=16, message=10**9)