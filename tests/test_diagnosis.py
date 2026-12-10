from rsa_slicer.diagnosis import suggest_attacks


def test_small_e_suggests_small_exponent():
    assert suggest_attacks(n=3233, e=3) == ["small_exponent"]


def test_large_e_suggests_wiener():
    assert suggest_attacks(n=3233, e=1000) == ["wiener"]


def test_no_clear_hint_falls_back_to_fermat():
    assert suggest_attacks(n=2**200, e=65537) == ["fermat"]