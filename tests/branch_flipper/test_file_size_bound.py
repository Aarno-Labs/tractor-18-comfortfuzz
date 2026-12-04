"""The solver's file_size_* handling: minimised, but never below the bytes
the constraints already read."""
import z3

from experiments.branch_flipper.flipper_util.solver import _minimize_file_size_vars


def _solve(expr, seed_size=4):
    s = z3.Optimize()
    s.add(expr)
    _minimize_file_size_vars(s, expr, seed_size=seed_size)
    assert s.check() == z3.sat
    return s.model()


def test_file_size_cannot_drop_below_a_referenced_byte():
    fs = z3.BitVec('file_size_0x1', 64)
    b = z3.BitVec('**value_0_0x10_0x10_little', 8)
    # `size - 1 > 20` with size = file_size: without the bound the minimiser
    # answers file_size = 0 and lets the subtraction wrap.
    m = _solve(z3.And(b == 7, z3.UGT(fs - 1, 20)))
    assert m[fs].as_long() == 22


def test_file_size_is_still_minimised_without_byte_references():
    fs = z3.BitVec('file_size_0x1', 64)
    m = _solve(z3.UGE(fs, 3))
    assert m[fs].as_long() == 3


def test_bound_skipped_with_several_streams():
    a = z3.BitVec('file_size_0x1', 64)
    c = z3.BitVec('file_size_0x2', 64)
    b = z3.BitVec('**value_0_0x10_0x10_little', 8)
    m = _solve(z3.And(b == 1, a + c == 5))
    # Offsets cannot be assigned to one stream: no bound, plain minimisation.
    assert m[a].as_long() + m[c].as_long() == 5
