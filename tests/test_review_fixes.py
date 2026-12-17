import pytest

from rsa_slicer import main as main_module
from rsa_slicer.diagnosis import (
    CONFIRMED,
    NO_WEAKNESS,
    POTENTIAL,
    diagnose,
)
from rsa_slicer.key_generator import generate_small_exponent_challenge
from rsa_slicer.main import main
from rsa_slicer.parser import parse_challenge


def test_confirmed_status_for_exact_small_exponent_power():
    c = generate_small_exponent_challenge(bits=64, e=3, message=42)
    assert diagnose(c["n"], c["e"], c["c"]).checks[0].status == CONFIRMED


def test_potential_status_when_small_e_but_no_ciphertext():
    assert diagnose(3233, 3).checks[0].status == POTENTIAL


def test_no_weakness_status_when_ciphertext_is_not_a_power():
    assert diagnose(3233, 3, 2790).checks[0].status == NO_WEAKNESS


def test_confirmed_status_for_close_factors():
    assert diagnose(3233, 3).checks[1].status == CONFIRMED


def test_no_weakness_status_when_fermat_probe_runs_out():
    assert diagnose(3 * 1000003, 3).checks[1].status == NO_WEAKNESS


def test_overall_status_is_strongest_check():
    report = diagnose(3233, 3)
    assert report.overall_status == CONFIRMED


def test_overall_status_is_potential_when_only_suspected():
    assert diagnose(3 * 1000003, 3).overall_status == POTENTIAL


def test_overall_status_no_weakness_for_safe_modulus():
    assert diagnose(3 * 1000003, 1000001, 5).overall_status == NO_WEAKNESS


def test_to_dict_includes_overall_status():
    assert diagnose(3233, 3).to_dict()["overall_status"] == CONFIRMED


def test_parser_accepts_zero_ciphertext_as_valid_range():
    assert parse_challenge("n = 3233\ne = 17\nc = 0\n")["c"] == 0


def test_parser_still_rejects_ciphertext_equal_to_modulus():
    with pytest.raises(ValueError, match="0 <= c < n"):
        parse_challenge("n = 3233\ne = 17\nc = 3233\n")


def test_cli_reports_unexpected_error_without_traceback(tmp_path, capsys, monkeypatch):
    def broken(path, attack):
        raise RuntimeError("something unexpected")

    monkeypatch.setattr(main_module, "run_analyze", broken)
    path = tmp_path / "any.txt"
    path.write_text("n = 3233\ne = 17\nc = 2790\n", encoding="utf-8")
    exit_code = main(["analyze", str(path)])
    assert exit_code == 1
    assert "unexpected problem" in capsys.readouterr().err