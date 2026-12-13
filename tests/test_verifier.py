from rsa_slicer.verifier import verify_decryption, verify_factors


def test_verify_factors_accepts_correct_pair():
    assert verify_factors(3233, 61, 53)


def test_verify_factors_accepts_another_correct_pair():
    assert verify_factors(91, 7, 13)


def test_verify_factors_rejects_wrong_pair():
    assert not verify_factors(3233, 61, 52)


def test_verify_factors_rejects_trivial_factor():
    assert not verify_factors(3233, 1, 3233)


def test_verify_factors_rejects_equal_factors():
    assert not verify_factors(121, 11, 11)


def test_verify_factors_rejects_composite_factor():
    assert not verify_factors(63, 9, 7)


def test_verify_decryption_accepts_correct_key():
    assert verify_decryption(c=2790, d=2753, n=3233, expected=65)


def test_verify_decryption_rejects_wrong_key():
    assert not verify_decryption(c=2790, d=2752, n=3233, expected=65)


def test_verify_decryption_accepts_zero_message():
    assert verify_decryption(c=0, d=3, n=3233, expected=0)


def test_verify_decryption_rejects_invalid_modulus():
    assert not verify_decryption(c=5, d=3, n=1, expected=0)
    assert not verify_decryption(c=5, d=3, n=0, expected=0)


def test_verify_decryption_rejects_negative_ciphertext():
    assert not verify_decryption(c=-1, d=2753, n=3233, expected=65)


def test_verify_decryption_rejects_ciphertext_not_below_modulus():
    assert not verify_decryption(c=3233, d=2753, n=3233, expected=65)


def test_verify_decryption_rejects_expected_out_of_range():
    assert not verify_decryption(c=2790, d=2753, n=3233, expected=-65)
    assert not verify_decryption(c=2790, d=2753, n=3233, expected=3233)


def test_verify_decryption_rejects_zero_private_exponent():
    assert not verify_decryption(c=2790, d=0, n=3233, expected=65)


def test_verify_decryption_rejects_negative_private_exponent():
    assert not verify_decryption(c=2790, d=-2753, n=3233, expected=65)