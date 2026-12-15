import pytest

from rsa_slicer import diagnosis
from rsa_slicer.diagnosis import (
    DEFAULT_CONFIG,
    DiagnosisConfig,
    diagnose,
    factors_are_close,
    suggest_attacks,
)
from rsa_slicer.key_generator import generate_small_exponent_challenge

LARGE_ODD_N = 10**20 + 1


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


def test_small_exponent_alone_is_not_a_weakness():
    small_exponent_check = diagnose(3233, 3).checks[0]
    assert not small_exponent_check.detected


def test_small_exponent_not_detected_above_limit_even_with_exact_power():
    report = diagnose(LARGE_ODD_N, 19, 2**19)
    assert not report.checks[0].detected


def test_configured_small_e_limit_is_respected():
    c = 42**5
    assert diagnose(LARGE_ODD_N, 5, c).checks[0].detected
    strict = DiagnosisConfig(small_e_limit=3)
    assert not diagnose(LARGE_ODD_N, 5, c, config=strict).checks[0].detected


def test_wiener_is_never_suggested_automatically():
    assert "wiener" not in suggest_attacks(n=3233, e=1001)


def test_fermat_not_suggested_when_factors_are_far_apart():
    assert "fermat" not in suggest_attacks(n=3 * 1000003, e=3)


def test_fermat_not_suggested_for_perfect_square():
    assert "fermat" not in suggest_attacks(n=101 * 101, e=3)


def test_failed_fermat_check_does_not_claim_security():
    fermat_check = diagnose(3 * 1000003, 3).checks[1]
    assert not fermat_check.detected
    assert "does not prove" in fermat_check.reason


def test_fermat_evidence_contains_recovered_factors():
    fermat_check = diagnose(3233, 3).checks[1]
    assert fermat_check.detected
    assert "p = 53" in fermat_check.evidence
    assert fermat_check.recommended_attack == "fermat"


def test_invalid_probe_factors_are_not_detected(monkeypatch):
    monkeypatch.setattr(diagnosis, "search_factors", lambda n, max_steps: (9, 7, 1))
    fermat_check = diagnose(63, 3).checks[1]
    assert not fermat_check.detected
    assert "not two distinct primes" in fermat_check.evidence


def test_probe_steps_from_config_are_used(monkeypatch):
    seen = {}

    def fake_search(n, max_steps):
        seen["max_steps"] = max_steps
        raise ValueError("gave up")

    monkeypatch.setattr(diagnosis, "search_factors", fake_search)
    diagnose(3233, 3, config=DiagnosisConfig(fermat_probe_steps=7))
    assert seen["max_steps"] == 7


def test_every_check_has_evidence_and_stage():
    report = diagnose(3233, 3)
    assert len(report.checks) == 2
    for check in report.checks:
        assert check.weakness
        assert check.evidence
        assert check.reason
        assert check.stage == "preliminary check"


def test_missing_ciphertext_is_recorded_as_evidence():
    assert "no ciphertext" in diagnose(3233, 3).checks[0].evidence


def test_report_contains_disclaimer():
    assert "does not prove" in diagnose(3233, 3).note


def test_report_recommended_attacks_match_suggest_attacks():
    c = generate_small_exponent_challenge(bits=64, e=3, message=42)
    report = diagnose(c["n"], c["e"], c["c"])
    assert report.recommended_attacks == suggest_attacks(c["n"], c["e"], c["c"])


def test_report_to_dict_is_plain_data():
    data = diagnose(3233, 3).to_dict()
    assert data["n"] == 3233
    assert data["checks"][1]["recommended_attack"] == "fermat"


def test_rejects_even_modulus():
    with pytest.raises(ValueError):
        suggest_attacks(n=3234, e=3)


def test_rejects_invalid_exponent():
    with pytest.raises(ValueError):
        suggest_attacks(n=3233, e=4)


def test_rejects_exponent_one():
    with pytest.raises(ValueError):
        diagnose(3233, 1)


def test_rejects_negative_ciphertext():
    with pytest.raises(ValueError, match="0 <= c < n"):
        diagnose(3233, 3, -1)


def test_rejects_ciphertext_equal_to_modulus():
    with pytest.raises(ValueError, match="0 <= c < n"):
        diagnose(3233, 3, 3233)


def test_accepts_ciphertext_just_below_modulus():
    assert diagnose(3233, 3, 3232).n == 3233


def test_rejects_non_integer_modulus():
    with pytest.raises(TypeError):
        diagnose(3233.0, 3)


def test_rejects_non_integer_ciphertext():
    with pytest.raises(TypeError):
        diagnose(3233, 3, "5")


def test_config_rejects_small_limit_below_three():
    with pytest.raises(ValueError):
        DiagnosisConfig(small_e_limit=2)


def test_config_rejects_zero_probe_steps():
    with pytest.raises(ValueError):
        DiagnosisConfig(fermat_probe_steps=0)


def test_default_config_values():
    assert DEFAULT_CONFIG.small_e_limit == 17
    assert DEFAULT_CONFIG.fermat_probe_steps == 1000