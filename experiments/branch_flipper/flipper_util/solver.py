import threading
from typing import Optional, Set, Tuple, cast

import os
import z3
import z3.z3util

from util.dfsan import SwitchConstraint
from util.sinks import Constraint
from util.utils import raw_byte_prefix, get_raw_byte_info


# z3 op kinds for *strict* inequalities.  Used by the boundary-equality
# probe: for `a < b` / `a > b`, equality (`a == b`) sits on the taken=False
# side of the strict comparison, which a plain boolean flip cannot express.
# For non-strict `<=` / `>=` the equality case is already inside the
# taken=True region, so the regular flip already covers it.
_STRICT_INEQ_OPS = frozenset([
    z3.Z3_OP_UGT, z3.Z3_OP_ULT,
    z3.Z3_OP_SGT, z3.Z3_OP_SLT,
])


def strict_inequality_operands(
        expr: z3.BoolRef) -> Optional[Tuple[z3.ExprRef, z3.ExprRef]]:
    """If `expr` is rooted at a strict inequality (UGT/ULT/SGT/SLT), return
    its two operands so the caller can assert `lhs == rhs`.  Returns None
    for any other shape (including UGE/ULE/SGE/SLE, equality, and boolean
    combinators like And/Or/Not)."""
    try:
        kind = expr.decl().kind()
    except (AttributeError, z3.Z3Exception):
        return None
    if kind not in _STRICT_INEQ_OPS:
        return None
    kids = expr.children()
    if len(kids) != 2:
        return None
    return kids[0], kids[1]

# Z3's Python bindings use a global context that is not thread-safe.
# Serialise all solver creation/solving across threads; the expensive app
# runs happen outside this lock so parallelism is still effective.
_z3_lock = threading.Lock()


_SOFT_LOOP_EXIT = os.getenv('COMFORT_SOFT_LOOP_EXIT', '') == '1'


def _repair_softly(c: Constraint) -> bool:
    """Should divergence repair enforce c as a soft constraint?

    True when c is a loop-exit test whose taken direction left the loop:
    enforcing it hard pins the seed's iteration count, which is exactly what a
    target inside the loop may need to change.  Gated by COMFORT_SOFT_LOOP_EXIT=1
    and requires the parser's loop annotation on the record.
    """
    exits = getattr(c, 'exits_loop', None)
    return _SOFT_LOOP_EXIT and exits is not None and exits()


def _add_soft_constraint_to_solver(solver: z3.Optimize, c: Constraint,
                                   weight: int = 2) -> None:
    """Prefer, but do not require, that constraint c takes its original path."""
    from experiments.branch_flipper.flipper_util.constraint_scan import _switch_case_tag
    if isinstance(c, SwitchConstraint):
        switch_expr = cast(z3.BitVecRef, c.expr.expression)
        tag = _switch_case_tag(c)
        if tag is not None:
            solver.add_soft(switch_expr == tag, weight=weight)
        else:
            for case_val in c.cases:
                solver.add_soft(switch_expr != case_val, weight=weight)
    else:
        acc_expr = cast(z3.BoolRef, c.expr.expression)
        solver.add_soft(acc_expr == c.runtime_boolean_value(), weight=weight)


def _add_constraint_to_solver(solver: z3.Optimize, c: Constraint) -> None:
    """Enforce that constraint c takes its original path in the solver."""
    from experiments.branch_flipper.flipper_util.constraint_scan import _switch_case_tag
    if isinstance(c, SwitchConstraint):
        switch_expr = cast(z3.BitVecRef, c.expr.expression)
        tag = _switch_case_tag(c)
        if tag is not None:
            solver.add(switch_expr == tag)
        else:
            for case_val in c.cases:
                solver.add(switch_expr != case_val)
    else:
        acc_expr = cast(z3.BoolRef, c.expr.expression)
        solver.add(acc_expr == c.runtime_boolean_value())


# Bytes that end a C string read with fgets/strcspn.  Soft, so a target that
# genuinely needs one of them still gets it.
_STRING_ENDING_BYTES = (0x00, 0x0a, 0x0d)
_PREFER_STRING_SAFE = os.getenv('COMFORT_STRING_SAFE_BYTES', '') == '1'


def _prefer_string_safe_bytes(solver: z3.Optimize, *exprs: z3.ExprRef) -> None:
    """Soft-constrain input bytes away from NUL/CR/LF.

    Without this the solver's free choice for "any non-digit" is 0x00, which
    truncates the string and diverts the path at every later length check.
    Gated by COMFORT_STRING_SAFE_BYTES=1.
    """
    if not _PREFER_STRING_SAFE:
        return
    seen: Set[str] = set()
    for expr in exprs:
        for var in z3.z3util.get_vars(expr):
            name = str(var)
            if name.startswith('**value_') and name not in seen and z3.is_bv(var) \
                    and var.size() == 8:
                seen.add(name)
                for b in _STRING_ENDING_BYTES:
                    solver.add_soft(var != b, weight=1)


_MODEL_STRLEN = os.getenv('COMFORT_MODEL_STRLEN', '') == '1'
_STRLEN_GROWTH = int(os.getenv('COMFORT_STRLEN_GROWTH', '64'))
# Most a file_size_* var may exceed the seed's size, in bytes.
_FILE_GROWTH = int(os.getenv('COMFORT_FILE_GROWTH', '65536'))
_MODEL_STRSTR = os.getenv('COMFORT_MODEL_STRSTR', '') == '1'


def _is_strlen_indexof(info) -> bool:
    """DFSan logs strlen/strnlen as an indexof with an empty or NUL needle."""
    return len(info.needle) == 0 or info.needle == b'\x00'


def _model_strlen_vars(solver: z3.Optimize, *exprs: z3.ExprRef) -> None:
    """Tie strlen `**index_` vars to the string they measure.

    The var is the strlen return value and is otherwise free.  Bound it to
    the current length plus COMFORT_STRLEN_GROWTH, require the bytes it
    covers to be non-NUL, and prefer the smallest length change.  Gated by
    COMFORT_MODEL_STRLEN=1.
    """
    if not (_MODEL_STRLEN or _MODEL_STRSTR):
        return
    from util.metadata import Metadata
    seen: Set[str] = set()
    for expr in exprs:
        for var in z3.z3util.get_vars(expr):
            name = str(var)
            if not name.startswith('**index_') or name in seen or not z3.is_bv(var):
                continue
            seen.add(name)
            try:
                info = Metadata.get_first_indexof_info_for(name)
                string_info = Metadata.get_first_string_info_for(info.string_name)
            except (ValueError, KeyError):
                continue
            if not _is_strlen_indexof(info):
                if _MODEL_STRSTR:
                    _model_strstr_var(solver, var, info, string_info)
                continue
            if not _MODEL_STRLEN:
                continue
            length = string_info.length
            bw = var.size()
            solver.add(z3.ULE(var, z3.BitVecVal(length + _STRLEN_GROWTH, bw)))
            for char in string_info.chars:
                byte = char['expr'].expression
                solver.add(z3.Implies(z3.UGT(var, z3.BitVecVal(char['offset'], bw)),
                                      byte != z3.BitVecVal(0, byte.size())))
            cur = z3.BitVecVal(length, bw)
            solver.minimize(z3.If(z3.UGE(var, cur), var - cur, cur - var))


def _model_strstr_var(solver: z3.Optimize, var: z3.BitVecRef, info, string_info) -> None:
    """Tie a strstr `**index_` var (an address) to the haystack bytes.

    The var is 0 when the needle is absent from every position, else the
    address of the first position whose bytes equal the needle.  Positions
    are limited to the bytes DFSan recorded for the string.
    """
    needle = info.needle
    n = len(needle)
    bw = var.size()
    chars = {c['offset']: c['expr'].expression for c in string_info.chars}
    base = info.string_address
    # The haystack pointer is usually a constant, but a strstr inside a loop
    # over tainted offsets (`p = strstr(p + 1, ...)`) starts at a symbolic
    # address.  Then every position is a candidate, and whether a match at
    # position k counts depends on the solver's choice of start.
    start = z3.simplify(info.start_expr)
    if z3.is_bv_value(start):
        first = max(0, start.as_long() - base)
        start_sym = None
    else:
        first = 0
        start_sym = start if start.size() == bw else z3.ZeroExt(bw - start.size(), start) \
            if start.size() < bw else z3.Extract(bw - 1, 0, start)
    matches = []
    for k in range(first, string_info.length - n + 1):
        if any(k + j not in chars for j in range(n)):
            continue
        eq = [chars[k + j] == z3.BitVecVal(needle[j], chars[k + j].size()) for j in range(n)]
        match = z3.And(*eq) if len(eq) > 1 else eq[0]
        if start_sym is not None:
            # A match before the start pointer is not one strstr can see.
            match = z3.And(z3.UGE(z3.BitVecVal(base + k, bw), start_sym), match)
        matches.append((k, match))
    zero = z3.BitVecVal(0, bw)
    choices = [var == zero]
    for i, (k, match) in enumerate(matches):
        here = var == z3.BitVecVal(base + k, bw)
        choices.append(here)
        earlier = [z3.Not(m) for _, m in matches[:i]]
        solver.add(z3.Implies(here, z3.And(match, *earlier) if earlier else match))
    solver.add(z3.Implies(var == zero, z3.And(*[z3.Not(m) for _, m in matches])
                          if matches else z3.BoolVal(True)))
    solver.add(z3.Or(*choices))
    # Absent is the smallest edit when the prefix does not force a match.
    solver.add_soft(var == zero, weight=1)


# A walk of one expression for float-to-int conversions stops after this many nodes (loop-accumulated expressions
# are huge).  The conversions found are remembered per expression, so the constraints of a seed are walked once and
# not again at every solve; the entry holds the expression, which keeps its id from being reused.
_FP_WALK_NODES = 50000
_fp_conversions: dict = {}


def _float_to_int_terms(root: z3.ExprRef) -> list:
    hit = _fp_conversions.get(root.get_id())
    if hit is not None:
        return hit[1]
    terms = []; seen: Set[int] = set(); stack = [root]
    while stack and len(seen) < _FP_WALK_NODES:
        e = stack.pop()
        if e.get_id() in seen or not z3.is_app(e):
            continue
        seen.add(e.get_id())
        if e.decl().kind() in (z3.Z3_OP_FPA_TO_SBV, z3.Z3_OP_FPA_TO_UBV) and e.num_args() == 2:
            terms.append(e)
        stack.extend(e.children())
    if len(_fp_conversions) >= 20000:
        _fp_conversions.clear()
    _fp_conversions[root.get_id()] = (root, terms)
    return terms


def _bound_float_to_int(solver: z3.Optimize, *exprs: z3.ExprRef) -> None:
    """Keep every float-to-int conversion in *exprs* inside its defined range.

    SMT leaves fp.to_sbv / fp.to_ubv unspecified for NaN, infinity and values
    the integer type cannot hold, so the solver may pick such a float and give
    the conversion any result it likes (`(int)x == 12` solved with
    x = -618475290628).  The program computes something else for that input.
    Require the operand to be in range, which also rules out NaN.
    """
    done: Set[int] = set()
    for root in exprs:
        for e in _float_to_int_terms(root):
            if e.get_id() in done:
                continue
            done.add(e.get_id())
            x = e.arg(1); bits = e.size(); signed = e.decl().kind() == z3.Z3_OP_FPA_TO_SBV
            low = -(1 << (bits - 1)) if signed else 0
            high = 1 << (bits - 1) if signed else 1 << bits
            solver.add(z3.fpGEQ(x, z3.FPVal(low, x.sort())), z3.fpLT(x, z3.FPVal(high, x.sort())))


def _minimize_file_size_vars(solver: z3.Optimize, *exprs: z3.ExprRef,
                             seed_size: Optional[int] = None) -> None:
    """Add minimize objectives for any file_size_* variables found in exprs.

    file_size_ variables are often unconstrained, so the solver can assign
    arbitrarily large values to them.  Minimizing them biases the optimizer
    toward small file sizes without affecting satisfiability of other constraints.
    With seed_size, also bound them to seed_size + COMFORT_FILE_GROWTH: a
    timed-out optimize or a var outside the scan window otherwise yields a
    10 MB zero-padded file (lil: 1.4 GB trace, parser past 6 GB).
    """
    seen: Set[str] = set()
    size_vars = []
    last_byte = -1
    for expr in exprs:
        for var in z3.z3util.get_vars(expr):
            name = str(var)
            if name.startswith('file_size_') and name not in seen:
                seen.add(name)
                solver.minimize(var)
                if z3.is_bv(var):
                    size_vars.append(var)
                if seed_size is not None and z3.is_bv(var):
                    solver.add(z3.ULE(var, z3.BitVecVal(seed_size + _FILE_GROWTH,
                                                        var.size())))
            elif raw_byte_prefix(name):
                try:
                    last_byte = max(last_byte, get_raw_byte_info(name)['end'])
                except ValueError:
                    pass
    # Every input byte these constraints mention was read from the file, so
    # the file must hold it: file_size > last referenced offset.  Without the
    # bound the minimiser answers a length test with a file too short to reach
    # the test, or with 0 so that `size - 1` wraps (libgit2 packfile: every
    # indexer.c:657 attempt truncated the input to nothing).  Only for a
    # single stream -- with several the offsets cannot be assigned to one.
    if len(size_vars) == 1 and last_byte >= 0:
        var = size_vars[0]
        solver.add(z3.UGT(var, z3.BitVecVal(last_byte, var.size())))
