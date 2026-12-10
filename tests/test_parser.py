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


def test_load_challenge_reads_file(tmp_path):
    f = tmp_path / "sample.txt"
    f.write_text("n = 3233\ne = 17\nc = 2790\n", encoding="utf-8")
    assert load_challenge(f) == {"n": 3233, "e": 17, "c": 2790}