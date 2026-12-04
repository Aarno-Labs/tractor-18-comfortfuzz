"""Float-to-int conversions are kept inside their defined range, where the
solver's answer and the program's agree."""
import z3

from experiments.branch_flipper.flipper_util.solver import _bound_float_to_int


def _value(expr, x):
    s = z3.Optimize()
    s.add(expr)
    _bound_float_to_int(s, expr)
    assert s.check() == z3.sat
    m = s.model()
    return float(m.eval(z3.fpToReal(x)).as_fraction())


def test_signed_conversion_is_solved_in_range():
    x = z3.FP('x', z3.Float64())
    # Unbounded, z3 may answer with a double far outside int and call the result 12.
    v = _value(z3.fpToSBV(z3.RTZ(), x, z3.BitVecSort(32)) == 12, x)
    assert 12 <= v < 13


def test_unsigned_conversion_is_solved_in_range():
    x = z3.FP('x', z3.Float32())
    v = _value(z3.fpToUBV(z3.RTZ(), x, z3.BitVecSort(8)) == 200, x)
    assert 200 <= v < 201


def test_out_of_range_result_is_unsat():
    x = z3.FP('x', z3.Float64())
    expr = z3.And(z3.fpToSBV(z3.RTZ(), x, z3.BitVecSort(32)) == 12, z3.fpGT(x, z3.FPVal(1e12, z3.Float64())))
    s = z3.Optimize()
    s.add(expr)
    _bound_float_to_int(s, expr)
    assert s.check() == z3.unsat


def test_expressions_without_conversions_are_untouched():
    b = z3.BitVec('b', 8)
    s = z3.Optimize()
    s.add(b == 7)
    _bound_float_to_int(s, b == 7)
    assert len(s.assertions()) == 1
