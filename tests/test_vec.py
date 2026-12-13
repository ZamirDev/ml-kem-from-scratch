from src.math.vec import vec_add, scalar_mul, dot, mat_vec_mul


def test_vec_add():
    # [4,15,2] + [3,5,8] = [7,20,10] -> mod17 -> [7,3,10]
    assert vec_add([4, 15, 2], [3, 5, 8], 17) == [7, 3, 10]


def test_scalar_mul():
    # 2 * [4,15,2] = [8,30,4] -> mod17 -> [8,13,4]
    assert scalar_mul(2, [4, 15, 2], 17) == [8, 13, 4]


def test_dot():
    # (4*3) + (15*5) + (2*8) = 12 + 75 + 16 = 103
    # 103 mod 17 = 1 (6*17=102, remainder 1)
    assert dot([4, 15, 2], [3, 5, 8], 17) == 1


def test_mat_vec_mul():
    # A*s where A=[[2,5],[1,3]], s=[4,2], q=17
    # row 0: (2*4)+(5*2)=18 mod17 = 1
    # row 1: (1*4)+(3*2)=10 mod17 = 10
    A = [[2, 5], [1, 3]]
    s = [4, 2]
    assert mat_vec_mul(A, s, 17) == [1, 10]
