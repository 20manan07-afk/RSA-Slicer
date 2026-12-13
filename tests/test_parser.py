import pytest

from rsa_slicer.parser import load_challenge, parse_challenge


def test_parse_basic_challenge():
    text = "n = 3233\ne = 17\nc = 2790\n"
    assert parse_challenge(text) == {"n": 3233, "e": 17, "c": 2790}


def test_parse_ignores_blank_lines_and_comments():
    text = "# RSA challenge\n\nn = 3233  # modulus\ne = 17\nc = 2790\n"
    assert parse_challenge(text) == {"n": 3233, "e": 17, "c": 2790}


def test_parse_missing_field_raises():
    with pytest.raises(ValueError, match="missing fields: c"):
        parse_challenge("n = 3233\ne = 17\n")


def test_parse_bad_number_raises():
    with pytest.raises(ValueError, match="not a whole number"):
        parse_challenge("n = abc\ne = 17\nc = 2790\n")


def test_parse_line_without_equals_raises():
    with pytest.raises(ValueError, match="expected"):
        parse_challenge("n 3233\n")


def test_parse_missing_name_raises():
    with pytest.raises(ValueError, match="missing name"):
        parse_challenge("= 3233\ne = 17\nc = 2790\n")


def test_parse_rejects_duplicate_field():
    with pytest.raises(ValueError, match="duplicate field 'n'"):
        parse_challenge("n = 3233\nn = 3233\ne = 17\nc = 2790\n")


def test_parse_rejects_small_modulus():
    with pytest.raises(ValueError, match="n must be at least 3"):
        parse_challenge("n = 2\ne = 3\nc = 1\n")


def test_parse_rejects_negative_modulus():
    with pytest.raises(ValueError, match="n must be at least 3"):
        parse_challenge("n = -3233\ne = 17\nc = 2790\n")


def test_parse_rejects_exponent_zero():
    with pytest.raises(ValueError, match="odd integer"):
        parse_challenge("n = 3233\ne = 0\nc = 2790\n")


def test_parse_rejects_exponent_one():
    with pytest.raises(ValueError, match="odd integer"):
        parse_challenge("n = 3233\ne = 1\nc = 2790\n")


def test_parse_rejects_even_exponent():
    with pytest.raises(ValueError, match="odd integer"):
        parse_challenge("n = 3233\ne = 4\nc = 2790\n")


def test_parse_rejects_negative_exponent():
    with pytest.raises(ValueError, match="odd integer"):
        parse_challenge("n = 3233\ne = -3\nc = 2790\n")


def test_parse_accepts_smallest_valid_exponent():
    assert parse_challenge("n = 3233\ne = 3\nc = 2790\n")["e"] == 3


def test_parse_accepts_standard_exponent():
    assert parse_challenge("n = 3233\ne = 65537\nc = 2790\n")["e"] == 65537


def test_parse_rejects_zero_ciphertext():
    with pytest.raises(ValueError, match="ciphertext"):
        parse_challenge("n = 3233\ne = 17\nc = 0\n")


def test_parse_rejects_negative_ciphertext():
    with pytest.raises(ValueError, match="ciphertext"):
        parse_challenge("n = 3233\ne = 17\nc = -5\n")


def test_parse_rejects_ciphertext_not_below_modulus():
    with pytest.raises(ValueError, match="ciphertext"):
        parse_challenge("n = 3233\ne = 17\nc = 3233\n")


def test_parse_accepts_ciphertext_at_upper_boundary():
    assert parse_challenge("n = 3233\ne = 17\nc = 3232\n")["c"] == 3232


def test_load_challenge_reads_file(tmp_path):
    f = tmp_path / "sample.txt"
    f.write_text("n = 3233\ne = 17\nc = 2790\n", encoding="utf-8")
    assert load_challenge(f) == {"n": 3233, "e": 17, "c": 2790}