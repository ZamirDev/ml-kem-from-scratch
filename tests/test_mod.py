from src.math.mod import mod, centered


def test_mod_basic():
    # 20 divided by 17 is 1 remainder 3
    assert mod(20, 17) == 3
    # 5 divided by 17 is 0 remainder 5
    assert mod(5, 17) == 5
    # 14 divided by 17 is 0 remainder 14
    assert mod(14, 17) == 14


def test_mod_negative():
    # -5 is the same as -5 + 17 = 12 (mod 17)
    assert mod(-5, 17) == 12
    # -1 is the same as 16 (mod 17)
    assert mod(-1, 17) == 16


def test_centered_basic():
    # values <= 8 stay the same (q=17, half=8)
    assert centered(3, 17) == 3
    assert centered(0, 17) == 0
    assert centered(8, 17) == 8

    # values > 8 get shifted down by 17 to be near 0
    assert centered(14, 17) == -3
    assert centered(16, 17) == -1
    assert centered(9, 17) == -8


def test_centered_negative_input():
    # centered() should handle negative inputs too
    # -5 mod 17 is 12, and centered(12,17) is 12-17 = -5
    assert centered(-5, 17) == -5

def test_centered_extra():
    assert mod(25,17) == 8
    assert centered(25,17) == 8