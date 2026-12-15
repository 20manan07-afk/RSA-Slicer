import pytest

from rsa_slicer.rsa_core import (
    SIGNATURE_WARNING,
    generate_keypair,
    sign,
    verify_signature,
)


def test_textbook_example_signature():
    assert sign(65, 2753, 3233) == 588


def test_textbook_example_verifies():
    assert verify_signature(65, 588, 17, 3233)


def test_valid_signature_verifies_for_generated_key():
    n, e, d, _, _ = generate_keypair(bits=128)
    for message in [0, 1, 2, 42, 123456789, n - 1]:
        signature = sign(message, d, n)
        assert verify_signature(message, signature, e, n)


def test_modified_message_is_rejected():
    n, e, d, _, _ = generate_keypair(bits=128)
    signature = sign(42, d, n)
    assert not verify_signature(43, signature, e, n)


def test_modified_signature_is_rejected():
    n, e, d, _, _ = generate_keypair(bits=128)
    signature = sign(42, d, n)
    assert not verify_signature(42, (signature + 1) % n, e, n)


def test_signature_from_other_key_is_rejected():
    n1, _, d1, _, _ = generate_keypair(bits=128)
    n2, e2, _, _, _ = generate_keypair(bits=128)
    signature = sign(42, d1, n1)
    assert not verify_signature(42, signature, e2, n2)


def test_signature_out_of_range_is_rejected():
    n, e, _, _, _ = generate_keypair(bits=128)
    assert not verify_signature(42, -1, e, n)
    assert not verify_signature(42, n, e, n)


def test_message_out_of_range_is_not_verified():
    n, e, d, _, _ = generate_keypair(bits=128)
    signature = sign(42, d, n)
    assert not verify_signature(-42, signature, e, n)
    assert not verify_signature(n, signature, e, n)


def test_sign_rejects_message_out_of_range():
    n, _, d, _, _ = generate_keypair(bits=128)
    with pytest.raises(ValueError):
        sign(n, d, n)
    with pytest.raises(ValueError):
        sign(-1, d, n)


def test_sign_rejects_non_positive_private_exponent():
    with pytest.raises(ValueError):
        sign(42, 0, 3233)


def test_sign_rejects_invalid_modulus():
    with pytest.raises(ValueError):
        sign(1, 3, 1)


def test_verify_rejects_invalid_public_exponent():
    with pytest.raises(ValueError):
        verify_signature(42, 5, 4, 3233)


def test_verify_rejects_invalid_modulus():
    with pytest.raises(ValueError):
        verify_signature(0, 0, 3, 1)


def test_warning_says_textbook_rsa_is_not_secure():
    assert "not secure" in SIGNATURE_WARNING
    assert "RSA-PSS" in SIGNATURE_WARNING