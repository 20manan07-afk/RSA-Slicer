from rsa_slicer import main as main_module
from rsa_slicer.main import main


def test_analyze_fermat_challenge_succeeds(tmp_path, capsys):
    path = tmp_path / "fermat.txt"
    path.write_text("n = 3233\ne = 17\nc = 2790\n", encoding="utf-8")
    exit_code = main(["analyze", str(path)])
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Recovered message" in output


def test_analyze_missing_file_returns_error(tmp_path, capsys):
    exit_code = main(["analyze", str(tmp_path / "missing.txt")])
    assert exit_code == 1
    assert "file not found" in capsys.readouterr().err


def test_analyze_invalid_file_returns_error(tmp_path, capsys):
    path = tmp_path / "bad.txt"
    path.write_text("n = abc\ne = 17\nc = 2790\n", encoding="utf-8")
    exit_code = main(["analyze", str(path)])
    assert exit_code == 1
    assert "invalid challenge file" in capsys.readouterr().err


def test_analyze_attack_failure_returns_two(tmp_path, capsys, monkeypatch):
    def failing_attack(challenge):
        raise ValueError("Fermat gave up after 1000000 steps")

    monkeypatch.setitem(main_module.ATTACKS, "fermat", failing_attack)
    path = tmp_path / "any.txt"
    path.write_text("n = 3233\ne = 17\nc = 2790\n", encoding="utf-8")
    exit_code = main(["analyze", str(path)])
    output = capsys.readouterr().out
    assert exit_code == 2
    assert "failed" in output
    assert "gave up" in output