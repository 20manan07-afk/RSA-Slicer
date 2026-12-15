import pytest

from rsa_slicer import main as main_module
from rsa_slicer.key_generator import (
    generate_challenge,
    generate_close_primes_challenge,
    generate_small_exponent_challenge,
    write_challenge,
)
from rsa_slicer.main import main, plan_attacks

# Two close primes, both ≡ 1 (mod 3), so e = 3 is valid for this modulus.
CLOSE_P = 2774540381
CLOSE_Q = 2774540387


def save_challenge(challenge, tmp_path, name="challenge.txt"):
    path = tmp_path / name
    write_challenge(challenge, path)
    return str(path)


def write_text(tmp_path, text, name="challenge.txt"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def close_primes_with_small_exponent(tmp_path):
    n = CLOSE_P * CLOSE_Q
    return write_text(tmp_path, f"n = {n}\ne = 3\nc = {42**3}\n")


def test_analyze_fermat_challenge_succeeds(tmp_path, capsys):
    path = write_text(tmp_path, "n = 3233\ne = 17\nc = 2790\n")
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Recovered message" in output


def test_analyze_missing_file_returns_error(tmp_path, capsys):
    exit_code = main(["analyze", str(tmp_path / "missing.txt")])
    assert exit_code == 1
    assert "file not found" in capsys.readouterr().err


def test_analyze_invalid_file_returns_error(tmp_path, capsys):
    path = write_text(tmp_path, "n = abc\ne = 17\nc = 2790\n", name="bad.txt")
    exit_code = main(["analyze", path])
    assert exit_code == 1
    assert "invalid challenge file" in capsys.readouterr().err


def test_automatic_mode_selects_fermat_for_close_primes(tmp_path, capsys):
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Selected attack: fermat" in output
    assert "Recovered message: 42" in output
    assert "Verification:      passed" in output


def test_automatic_mode_selects_small_exponent_when_detected(tmp_path, capsys):
    path = save_challenge(generate_small_exponent_challenge(bits=64, e=3, message=42), tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Selected attack: small_exponent" in output
    assert "Recovered message: 42" in output


def test_automatic_mode_reports_no_weakness(tmp_path, capsys):
    path = save_challenge(generate_challenge(bits=64), tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 3
    assert "No weakness was detected" in output
    assert "Recovered message" not in output


def test_falls_back_to_next_attack_when_first_fails(tmp_path, capsys, monkeypatch):
    def failing_small_exponent(challenge):
        raise ValueError("forced failure for this test")

    monkeypatch.setitem(main_module.ATTACKS, "small_exponent", failing_small_exponent)
    path = close_primes_with_small_exponent(tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Recommended attacks: small_exponent, fermat" in output
    assert output.index("Selected attack: small_exponent") < output.index(
        "Selected attack: fermat"
    )
    assert "Recovered message: 42" in output


def test_reports_failure_when_all_recommended_attacks_fail(tmp_path, capsys, monkeypatch):
    def failing(challenge):
        raise ValueError("forced failure for this test")

    monkeypatch.setitem(main_module.ATTACKS, "small_exponent", failing)
    monkeypatch.setitem(main_module.ATTACKS, "fermat", failing)
    path = close_primes_with_small_exponent(tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 2
    assert "None of the recommended attacks recovered the plaintext" in output
    assert "Recovered message" not in output


def test_wrong_plaintext_is_not_reported_as_solved(tmp_path, capsys, monkeypatch):
    def wrong_answer(challenge):
        return {"m": 1, "p": 53, "q": 61, "d": 1, "steps": 1}

    monkeypatch.setitem(main_module.ATTACKS, "fermat", wrong_answer)
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main(["analyze", path])
    output = capsys.readouterr().out
    assert exit_code == 2
    assert "Status:            failed" in output
    assert "verification failed" in output
    assert "Recovered message" not in output


def test_attack_exception_does_not_crash(tmp_path, capsys, monkeypatch):
    def broken(challenge):
        raise ZeroDivisionError("forced arithmetic failure")

    monkeypatch.setitem(main_module.ATTACKS, "fermat", broken)
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main(["analyze", path])
    assert exit_code == 2
    assert "failed" in capsys.readouterr().out


def test_manual_mode_runs_selected_attack(tmp_path, capsys):
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main(["analyze", path, "--attack", "fermat"])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Attack selected manually: fermat" in output
    assert "Recovered message: 42" in output


def test_manual_mode_runs_attack_even_if_not_recommended(tmp_path, capsys):
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main(["analyze", path, "--attack", "small_exponent"])
    output = capsys.readouterr().out
    assert exit_code == 2
    assert "Attack selected manually: small_exponent" in output
    assert "Status:            failed" in output


def test_automatic_mode_rejects_undiagnosable_challenge(tmp_path, capsys):
    path = write_text(tmp_path, "n = 3234\ne = 3\nc = 5\n")
    exit_code = main(["analyze", path])
    assert exit_code == 1
    assert "cannot diagnose" in capsys.readouterr().err


def test_manual_mode_still_runs_when_diagnosis_fails(tmp_path, capsys):
    path = write_text(tmp_path, "n = 3234\ne = 3\nc = 5\n")
    exit_code = main(["analyze", path, "--attack", "fermat"])
    output = capsys.readouterr().out
    assert exit_code == 2
    assert "diagnosis skipped" in output


def test_plan_attacks_orders_by_priority_and_flags_unavailable():
    runnable, unavailable = plan_attacks(["fermat", "small_exponent", "wiener"])
    assert runnable == ["small_exponent", "fermat"]
    assert unavailable == ["wiener"]


def test_plan_attacks_empty_when_nothing_recommended():
    assert plan_attacks([]) == ([], [])

    

def test_direct_form_runs_automatic_mode(tmp_path, capsys):
    path = save_challenge(generate_close_primes_challenge(bits=64, message=42), tmp_path)
    exit_code = main([path])
    assert exit_code == 0
    assert "Recovered message: 42" in capsys.readouterr().out


def test_direct_form_accepts_attack_option(tmp_path, capsys):
    path = write_text(tmp_path, "n = 3233\ne = 17\nc = 2790\n")
    exit_code = main([path, "--attack", "fermat"])
    assert exit_code == 0
    assert "Recovered message: 65" in capsys.readouterr().out


def test_no_arguments_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as info:
        main([])
    assert info.value.code == 2


def test_help_exits_cleanly(capsys):
    with pytest.raises(SystemExit) as info:
        main(["--help"])
    assert info.value.code == 0