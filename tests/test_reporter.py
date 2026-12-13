from rsa_slicer.reporter import format_result


def test_format_result_solved_fermat_includes_factors_and_iterations():
    result = {"p": 53, "q": 61, "d": 1, "m": 42, "steps": 1}
    text = format_result("fermat", result, 0.5)
    assert "Recovered message: 42" in text
    assert "Factors:           p = 53, q = 61" in text
    assert "Iterations:        1" in text
    assert "Status:            solved" in text


def test_format_result_solved_small_exponent_has_no_factors():
    text = format_result("small_exponent", {"m": 42}, 0.1)
    assert "Recovered message: 42" in text
    assert "Factors" not in text


def test_format_result_failed_shows_reason():
    text = format_result("fermat", None, 0.2, error="too many steps")
    assert "Status:            failed" in text
    assert "Reason:            too many steps" in text


def test_format_result_missing_message_is_reported_as_failed():
    text = format_result("fermat", {"p": 53}, 0.2)
    assert "Status:            failed" in text


def test_format_result_explains_success():
    text = format_result("fermat", {"p": 53, "q": 61, "m": 42}, 0.1)
    assert "Why it worked:" in text