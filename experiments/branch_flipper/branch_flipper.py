import concurrent.futures
import hashlib
import os
import re
import shutil
import tempfile
import threading

from dataclasses import dataclass, field, replace as dataclass_replace
from typing import (
    Type, List, Tuple, Dict, Set, Optional,
    Sequence, cast, Callable
)

from util.dfsan import SwitchConstraint
import z3
import z3.z3util

import ac2_logging
from util.app_info import app_info
from util.file_mutators import FileMutatorRaw
from util.utils import (
    cleanup_files,
    get_file_format
)
from util.experiment_util import (
    get_local_file_for_experiment,
    get_calcs_file_path,
    save_no_bug_info,
)
from util import initial_analysis
from util.dfsan import get_ordered_constraints
from util.sinks import (
    IndexSink,
    MemtransferSink,
    Constraint,
    BufferOverflowSink,
)

import util.types as ts

from experiments.branch_flipper.flipper_util.config import (
    SUPPORTED_SINK_TYPES, SupportedSink,
    BranchFlipResult, RunTimedOut,
    FlipPositionFilter, ParallelismConfig,
)
from experiments.branch_flipper.flipper_util.solver import (
    _prefer_string_safe_bytes, _repair_softly, _add_soft_constraint_to_solver,
    _z3_lock, _add_constraint_to_solver, _minimize_file_size_vars,
    _model_strlen_vars, _bound_float_to_int,
    strict_inequality_operands,
)
from experiments.branch_flipper.flipper_util.constraint_scan import (
    _run_calcs_pass_with_timeout, _scan_constraint_directions,
    _target_was_flipped_quick, _find_first_diverging_quick,
    _target_flipped_untainted,
    _target_was_flipped, _switch_case_tag, _find_first_diverging,
)


# FLIPPER_DEBUG_CONSTRAINTS=1 writes every constraint of every solve to the debug log.  Off by default: the
# log file handler takes debug records, so each one was rendered by the z3 printer (43% of attempt time, 2026-11-20).
DUMP_CONSTRAINTS = bool(os.environ.get('FLIPPER_DEBUG_CONSTRAINTS'))


def _expr_var_names(expr) -> Set[str]:
    """Names of the raw-byte variables *expr* reads (empty on failure)."""
    try:
        from util.z3_expr_utils import Z3ExprUtils
        return {str(v) for v in Z3ExprUtils.get_bv_variables_for(expr)}
    except Exception:
        return set()


def _diverged_by_own_flip(diverging: Constraint, assignment) -> bool:
    """Was the divergence at *diverging* caused by the solver's own assignment?

    True when the diverging constraint reads only input bytes that the
    assignment set.  Pinning such a constraint back to its original
    direction asks the solver to undo the flip it just made, so the
    backward repair is unsat by construction; the forward repair applies.
    """
    if not assignment:
        return False
    expr = getattr(getattr(diverging, 'expr', None), 'expression', None)
    if expr is None:
        return False
    names = _expr_var_names(expr)
    return bool(names) and names <= set(assignment.keys())


def _shadowing_pins(goal, pins, logger) -> list:
    """Which enforced prefix constraints contradict the flipped target by themselves?

    Called under _z3_lock after the repair's solve came back unsat.  Each hard
    pin is tried alone against the target; the ones that are unsat on their
    own are the shadowing checks.  An empty list means the contradiction
    needs several pins together (or only soft ones), which says less.
    """
    out = []
    tvars = _expr_var_names(goal)
    for c in pins:
        if _repair_softly(c):
            continue
        try:
            s = z3.Solver()
            s.set('timeout', 5000)
            s.add(goal)
            _add_constraint_to_solver(s, c)
            unsat = s.check().r == -1
            del s
        except Exception as exc:
            logger.debug('shadow probe failed at %s: %s', _short_ppt(c.ppt), exc)
            continue
        if unsat:
            cexpr = getattr(getattr(c, 'expr', None), 'expression', None)
            cvars = _expr_var_names(cexpr)
            # The same test: the pin in its original direction is equivalent to
            # the target's original direction (json.h's size pass re-checked by
            # its parse pass), not merely in conflict on this path (a harness
            # length guard against one occurrence's offset test).
            equivalent = False
            if cexpr is not None and not isinstance(c, SwitchConstraint):
                try:
                    s = z3.Solver()
                    s.set('timeout', 5000)
                    s.add((cast(z3.BoolRef, cexpr) == c.runtime_boolean_value()) != z3.Not(goal))
                    equivalent = s.check().r == -1
                    del s
                except Exception:
                    pass
            out.append({'ppt': _short_ppt(c.ppt), 'guid': str(c.guid),
                        'same_bytes': bool(cvars) and cvars <= tvars, 'equivalent': equivalent})
    return out


def _forward_repair(target_branch: Constraint, target_occ: int, original_taken: bool,
                    diverging: Constraint, mutated_input: str, calcs_file: str,
                    file_mutator, solution_translator, runner, run_timeout,
                    solver_timeout, stop_repair_at, depth: int, logger,
                    ) -> Optional[BranchFlipResult]:
    """Continue the flip from *mutated_input*, whose trace is *calcs_file*.

    Returns None when the target occurrence cannot be located in that trace
    (the caller then falls back to the backward repair).  Otherwise returns
    the result of flipping the same target under the new path, with
    ``input_file`` set to the final input that flipped it.
    """
    if os.getenv('COMFORT_MODEL_STRLEN') == '1' or os.getenv('COMFORT_MODEL_STRSTR') == '1':
        from util.metadata import Metadata
        Metadata.reset_universe()
    try:
        new_constraints = [c for c in get_ordered_constraints(calcs_file, constraint_limit=None)
                           if isinstance(c, Constraint)]
    except Exception as exc:
        logger.warning("Forward repair: could not parse the mutated run's trace: %s", exc)
        return None

    seen = 0
    index = None
    for i, c in enumerate(new_constraints):
        if c.guid == target_branch.guid:
            if seen == target_occ:
                index = i
                break
            seen += 1
    if index is None:
        logger.info("Forward repair: target occurrence %d of %s not in the mutated "
                    "run's trace, falling back to backward repair",
                    target_occ, _short_ppt(target_branch.ppt))
        return None

    new_target = new_constraints[index]
    if isinstance(new_target, SwitchConstraint) or \
            new_target.runtime_boolean_value() != original_taken:
        return None

    logger.info("Forward repair (%d left): divergence at %s reads only bytes the "
                "solver set; continuing from the mutated input",
                depth - 1, _short_ppt(diverging.ppt))

    sub = flip_branch(new_target, mutated_input, new_constraints[:index],
                      file_mutator, solution_translator, runner, run_timeout,
                      on_run=None, solver_timeout=solver_timeout,
                      stop_repair_at=stop_repair_at,
                      forward_repair_depth=depth - 1)
    if sub.flipped_branch:
        final = sub.input_file
        if final is None:
            # The sub-flip succeeded in one step: materialise its input, since
            # its assignment is relative to mutated_input, not the caller's seed.
            fd, final = tempfile.mkstemp(suffix=".FORWARD." + get_file_format(mutated_input))
            os.close(fd)
            file_mutator.mutate(mutated_input, final, sub.assignment)
        return sub._replace(input_file=final)
    # Not flipped: report the sub-result (its solver_status is what matters
    # to the caller) without an input file.
    return sub._replace(input_file=None)


def flip_branch(target_branch: Constraint,
                seed_file: str,
                path_constraints: Sequence[Constraint],
                file_mutator: ts.FileMutator,
                solution_translator: ts.SolutionTranslator,
                runner: ts.RunnerTy,
                run_timeout: Optional[int] = None,
                on_run: Optional[Callable] = None,
                solver_timeout: Optional[int] = 10000,
                stop_repair_at: Optional[Callable[[Constraint], bool]] = None,
                forward_repair_depth: int = 32,
                initial_constraints: Optional[Sequence[Constraint]] = None,
                repair: bool = True,
                ) -> BranchFlipResult:
    """Solve for the other direction of *target_branch* and verify by rerun.

    *repair=False* makes a flip one solve and one run: a rerun that did not
    take the target direction is reported as not flipped right away, with
    its assignment, instead of entering the divergence repair.  The caller
    saw the run through *on_run* and keeps it if it covered anything new;
    the target is left to a seed whose trace reaches it more shallowly.

    *initial_constraints* are prefix constraints enforced in their original
    direction from the first solve on, before any rerun has diverged.  The
    repair below discovers such pins one rerun at a time; a caller that
    already knows which ones an earlier flip of the same seed needed
    (the coverage driver's --carry-pins) passes them in and saves those
    runs.  They are hard constraints, so a solve that is unsat with them
    may be sat without: the caller decides whether to retry bare.

    *stop_repair_at*, when given, is asked about each diverging constraint
    before the divergence-repair recursion enforces it.  True means give up
    on this attempt instead: the caller knows the site's formula is not
    worth building (a hash backend, say).  Without it every divergence is
    repaired, whatever it runs through.

    *forward_repair_depth* bounds the forward repair.  The ordinary repair
    works backwards: a rerun that diverged gets the diverging constraint
    pinned to its original direction and the solve is repeated.  That is
    the wrong move when the divergence is the flip's own consequence -- a
    byte-at-a-time compare against a constant (libgit2 git__prefixcmp:
    the trace holds only the first mismatching byte, so the solve sets it,
    the rerun takes the loop one iteration further, and pinning that
    iteration back contradicts the target: unsat by construction, 189 of
    400 attempts in one download-refs pass).  When the diverging constraint
    reads only bytes the solver just assigned and the target was still
    reached, the flipper instead continues from the mutated input: it
    reparses that run's trace, finds the same target occurrence, and solves
    again under the new path, up to *forward_repair_depth* times.  Each step
    reveals one more byte.  The result then carries ``input_file``, the
    final mutated input, because its assignment is relative to the last
    intermediate input and not to *seed_file*.  0 disables it.
    """
    logger = ac2_logging.logger("flip branch")

    logger.debug("Flipping branch with seed file %s", seed_file)

    file_format_suffix = get_file_format(seed_file)

    first_assignment: List[Optional[ts.Assignment]] = [None]
    # Constant-continuation hint (see the forward repair): once per flip, a
    # divergence at a constraint carrying one re-solves with the rest of the
    # constant string pinned, so the whole string lands in one run.
    hint_used = [False]
    hint_exprs: List[z3.BoolRef] = []

    def flip_branch_rec(current_solver_constraints: List[Constraint]) -> BranchFlipResult:

        with _z3_lock:
            solver = z3.Optimize()
            if solver_timeout is not None:
                solver.set("timeout", solver_timeout)

            if isinstance(target_branch, SwitchConstraint):
                logger.debug("Encountered Switch constraint. Moving on")
                del solver
                return BranchFlipResult(False, None, current_solver_constraints, None)

            branch_expr = cast(z3.BoolRef, target_branch.expr.expression)
            original_taken = target_branch.runtime_boolean_value()
            logger.debug("\nTARGET BRANCH [%d] guid=%s" % (len(path_constraints), target_branch.guid))
            if DUMP_CONSTRAINTS:
                logger.debug(target_branch)
            solver.add(branch_expr == (not original_taken))
            for hint in hint_exprs:
                if DUMP_CONSTRAINTS:
                    logger.debug("\nCONTINUATION HINT\n%s", hint)
                solver.add(hint)

            # Enforce accumulated path constraints in their original direction
            for acc_constraint in current_solver_constraints:
                logger.debug("\nCONSTRAINT")
                if DUMP_CONSTRAINTS:
                    logger.debug(acc_constraint)
                if _repair_softly(acc_constraint):
                    _add_soft_constraint_to_solver(solver, acc_constraint)
                else:
                    _add_constraint_to_solver(solver, acc_constraint)

            # Limit expressions passed to _minimize_file_size_vars to avoid get_vars()
            # hanging on massive loop-accumulated expressions.  At high constraint indices
            # the target expression is a deeply nested loop body (thousands of If/LShR/UDiv
            # nodes) whose traversal never terminates in practice.  file_size_* variables
            # only appear in early format-check constraints, so we skip branch_expr when
            # the constraint is deep (len(path_constraints) >= 100) and cap path constraints
            # at 100.
            minimize_exprs = [c.expr.expression for c in current_solver_constraints[:100]]
            if len(path_constraints) < 100:
                minimize_exprs = [branch_expr] + minimize_exprs
            _minimize_file_size_vars(solver, *minimize_exprs,
                                     seed_size=os.path.getsize(seed_file))
            _prefer_string_safe_bytes(solver, *minimize_exprs)
            _model_strlen_vars(solver, *minimize_exprs)
            _bound_float_to_int(solver, branch_expr, *(c.expr.expression for c in current_solver_constraints))

            logger.debug("Asking solver for solution")

            check = solver.check().r
            if check != 1:
                status = 'unsat' if check == -1 else 'unknown'
                logger.error("%s — cannot flip branch",
                             'UNSAT' if status == 'unsat' else 'solver UNKNOWN (timeout/gave up)')
                shadow = None
                if status == 'unsat' and current_solver_constraints:
                    shadow = _shadowing_pins(branch_expr == (not original_taken),
                                             current_solver_constraints, logger)
                    if shadow:
                        logger.info("unsat: target shadowed by %s",
                                    ', '.join(p['ppt'] + ('' if p['same_bytes'] else ' (other bytes)')
                                              for p in shadow))
                del solver
                return BranchFlipResult(False, None, current_solver_constraints,
                                        None, solver_status=status, shadowed_by=shadow)

            solution = solver.model()
            assert solution is not None

            assignment = solution_translator.translate(solution)
            # Destroy all Z3 objects here, under the lock, before releasing it.
            # Z3's internal destructor is not thread-safe with concurrent solver
            # creation; keeping any z3 reference alive past this block would let
            # it be GC'd outside the lock on a concurrent thread.
            del solution, solver

        if first_assignment[0] is None:
            first_assignment[0] = assignment

        mutated_file = tempfile.mkstemp(suffix=".MUTATEDFILE." + file_format_suffix)
        cleanup_list = [mutated_file]

        file_mutator.mutate(seed_file, mutated_file[1], assignment)

        # Run the instrumented binary on the mutated input.  The timeout covers
        # only the program execution — JSON parsing is cheap by comparison.
        # The runtime is asked to log the target's direction even when its
        # condition is untainted (a compare that now succeeds returns a
        # constant and would otherwise leave the trace).
        log_opts = ['log_branch_ids=%s' % target_branch.guid]
        if run_timeout is not None:
            calcs_file = _run_calcs_pass_with_timeout(mutated_file[1], runner, run_timeout,
                                                      extra_options=log_opts)
        else:
            calcs_file = runner.calcs_pass(save_params=False, seed_file=mutated_file[1],
                                           extra_options=log_opts)
        if not calcs_file:
            cleanup_files(cleanup_list)
            return BranchFlipResult(False, None, current_solver_constraints,
                                    None, solver_status='sat')

        directions = _scan_constraint_directions(calcs_file)

        def drop_calcs() -> None:
            if not os.getenv('DONT_REMOVE_FILES') and os.path.exists(calcs_file):
                os.remove(calcs_file)

        if on_run is not None:
            on_run(assignment, directions)

        # The target is the record right after the prefix; a loop condition
        # shares its guid with earlier iterations, so pick the right one.
        target_occ = sum(1 for c in path_constraints if c.guid == target_branch.guid)
        if _target_was_flipped_quick(target_branch, directions, target_occ):
            logger.debug("Flipped the branch! %s direction=%s",
                         _short_ppt(target_branch.ppt), not original_taken)
            drop_calcs()
            cleanup_files(cleanup_list)
            return BranchFlipResult(True, assignment, current_solver_constraints,
                                    True, solver_status='sat')

        if _target_flipped_untainted(target_branch, directions):
            logger.info("Flipped the branch (condition now untainted): %s direction=%s",
                        _short_ppt(target_branch.ppt), not original_taken)
            drop_calcs()
            cleanup_files(cleanup_list)
            return BranchFlipResult(True, assignment, current_solver_constraints,
                                    True, solver_status='sat')

        if not repair:
            logger.info("Target branch not flipped; no repair (one solve, one run)")
            drop_calcs()
            cleanup_files(cleanup_list)
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        logger.info("Target branch not flipped, looking for first diverging constraint")

        first_diverging = _find_first_diverging_quick(path_constraints, directions)

        if first_diverging is None:
            drop_calcs()
            cleanup_files(cleanup_list)
            logger.error("No diverging constraint found, giving up")
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        if (forward_repair_depth > 0 and not hint_used[0]
                and getattr(first_diverging, 'continuation', None) is not None
                and _diverged_by_own_flip(first_diverging, assignment)):
            hint = None
            try:
                hint = cast(z3.BoolRef, first_diverging.continuation.expression)
            except Exception as exc:
                logger.debug("continuation hint at %s unusable: %s",
                             _short_ppt(first_diverging.ppt), exc)
            if hint is not None:
                hint_used[0] = True
                hint_exprs.append(hint)
                logger.info("Continuation hint at %s: re-solving with the rest of the "
                            "constant string pinned", _short_ppt(first_diverging.ppt))
                drop_calcs()
                cleanup_files(cleanup_list)
                return flip_branch_rec(current_solver_constraints)

        if (forward_repair_depth > 0
                and directions.at(target_branch.guid, target_occ) is not None
                and _diverged_by_own_flip(first_diverging, assignment)):
            forward = _forward_repair(
                target_branch, target_occ, original_taken, first_diverging,
                mutated_file[1], calcs_file, file_mutator, solution_translator,
                runner, run_timeout, solver_timeout, stop_repair_at,
                forward_repair_depth, logger)
            drop_calcs()
            if forward is not None:
                if forward.input_file != mutated_file[1]:
                    cleanup_files(cleanup_list)
                return forward
            # Could not continue from the mutated input (target occurrence not
            # found in its trace): fall through to the backward repair.

        drop_calcs()
        cleanup_files(cleanup_list)

        seen_ids = {id(c) for c in current_solver_constraints}
        if id(first_diverging) in seen_ids:
            logger.error("Already tried to fix diverging constraint %s, giving up "
                         "(occurrences no longer line up with the seed trace)",
                         _short_ppt(first_diverging.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat', stale_divergence=True)

        if stop_repair_at is not None and stop_repair_at(first_diverging):
            logger.info("Diverged at %s, which is outside repair scope -- giving up",
                        _short_ppt(first_diverging.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        logger.debug("First diverging constraint at %s, enforcing original direction",
                     _short_ppt(first_diverging.ppt))
        current_solver_constraints.append(first_diverging)
        return flip_branch_rec(current_solver_constraints)

    result = flip_branch_rec(list(initial_constraints or []))

    return result


def probe_branch_equality(target_branch: Constraint,
                          seed_file: str,
                          path_constraints: Sequence[Constraint],
                          file_mutator: ts.FileMutator,
                          solution_translator: ts.SolutionTranslator,
                          runner: ts.RunnerTy,
                          run_timeout: Optional[int] = None,
                          on_run: Optional[Callable] = None,
                          solver_timeout: Optional[int] = 10000,
                          require_nonzero: bool = False,
                          ) -> BranchFlipResult:
    """Boundary-equality probe for a strict-inequality branch.

    For a branch whose expression is `lhs <op> rhs` with op in
    {UGT, ULT, SGT, SLT}, solves for `lhs == rhs` — the equality case that
    plain boolean flipping cannot express — mutates the seed with that
    assignment, runs the instrumented binary, and checks whether the
    assignment held at the target branch.  Includes the same recursive
    divergence fix-up that `flip_branch` does: if an earlier branch
    diverged, enforce its original direction and re-solve.

    Success criterion: the target branch is reached AND its runtime
    direction is False.  Every strict inequality evaluates to False under
    equality, so observing False at the target is the best signal we have
    that the equality assignment actually held.  Note: if the original
    seed already took the False direction (e.g. a<b), a False direction
    post-probe is consistent with equality but not conclusive — the
    assignment could still be a<b with different bytes.  In either case
    the probe produced a concretely different input worth saving.

    Returns BranchFlipResult: flipped_branch=True on success (file should
    be saved to corpus), False otherwise.  `assignment` is None only when
    every solve along the recursion chain was UNSAT or degenerate.
    """
    logger = ac2_logging.logger("probe branch equality")

    if isinstance(target_branch, SwitchConstraint):
        logger.debug("Target is a SwitchConstraint — nothing to probe")
        return BranchFlipResult(False, None, list(path_constraints), None)

    branch_expr = cast(z3.BoolRef, target_branch.expr.expression)
    operands = strict_inequality_operands(branch_expr)
    if operands is None:
        logger.debug("Target expr is not a strict inequality — nothing to probe")
        return BranchFlipResult(False, None, list(path_constraints), None)
    lhs, rhs = operands

    op_name = branch_expr.decl().name()
    original_taken = target_branch.runtime_boolean_value()
    mode_tag = "nonzero" if require_nonzero else "natural"

    logger.info(
        "Boundary-equality probe [mode=%s] on %s [guid=%s, op=%s, "
        "original taken=%s, path_constraints=%d]",
        mode_tag, _short_ppt(target_branch.ppt), target_branch.guid, op_name,
        original_taken, len(path_constraints))
    logger.debug("  lhs expr: %s", lhs)
    logger.debug("  rhs expr: %s", rhs)

    file_format_suffix = get_file_format(seed_file)

    first_assignment: List[Optional[ts.Assignment]] = [None]

    def rec(current_solver_constraints: List[Constraint]) -> BranchFlipResult:
        depth = len(current_solver_constraints)
        with _z3_lock:
            solver = z3.Optimize()
            if solver_timeout is not None:
                solver.set("timeout", solver_timeout)

            solver.add(lhs == rhs)
            logger.debug("[depth %d] asserted lhs == rhs", depth)
            if require_nonzero:
                # Transitively forces rhs != 0 given lhs == rhs.
                solver.add(lhs != 0)
                logger.debug("[depth %d] asserted lhs != 0 (nonzero mode)", depth)

            for acc_constraint in current_solver_constraints:
                if DUMP_CONSTRAINTS:
                    logger.debug("[depth %d] enforcing path constraint: %s",
                                 depth, acc_constraint)
                _add_constraint_to_solver(solver, acc_constraint)

            # Same file_size minimisation cap as flip_branch; see comment there.
            minimize_exprs = [c.expr.expression for c in current_solver_constraints[:100]]
            if len(path_constraints) < 100:
                minimize_exprs = [branch_expr] + minimize_exprs
            _minimize_file_size_vars(solver, *minimize_exprs,
                                     seed_size=os.path.getsize(seed_file))
            _prefer_string_safe_bytes(solver, *minimize_exprs)
            _model_strlen_vars(solver, *minimize_exprs)
            _bound_float_to_int(solver, branch_expr, *(c.expr.expression for c in current_solver_constraints))

            logger.debug("[depth %d] asking solver for equality solution", depth)
            check = solver.check().r
            if check != 1:
                status = 'unsat' if check == -1 else 'unknown'
                logger.info(
                    "[depth %d] boundary-equality %s for %s — cannot make "
                    "lhs == rhs under %d enforced path constraint(s)",
                    depth, status.upper(), _short_ppt(target_branch.ppt), depth)
                del solver
                return BranchFlipResult(False, None, current_solver_constraints,
                                        None, solver_status=status)

            solution = solver.model()
            if len(solution.decls()) == 0:
                logger.info(
                    "[depth %d] boundary-equality degenerate (empty model) for "
                    "%s — lhs == rhs simplified to a tautology, no bytes to mutate",
                    depth, _short_ppt(target_branch.ppt))
                del solution, solver
                return BranchFlipResult(False, None, current_solver_constraints,
                                        None, solver_status='sat')

            assignment = solution_translator.translate(solution)
            logger.debug("[depth %d] solver SAT — assignment: %s", depth, assignment)
            del solution, solver

        if first_assignment[0] is None:
            first_assignment[0] = assignment

        mutated_file = tempfile.mkstemp(suffix=".MUTATEDFILE." + file_format_suffix)
        cleanup_list = [mutated_file]
        file_mutator.mutate(seed_file, mutated_file[1], assignment)
        logger.debug("[depth %d] mutated seed -> %s", depth, mutated_file[1])

        if run_timeout is not None:
            calcs_file = _run_calcs_pass_with_timeout(mutated_file[1], runner, run_timeout)
        else:
            calcs_file = runner.calcs_pass(save_params=False, seed_file=mutated_file[1])
        if not calcs_file:
            logger.info(
                "[depth %d] calcs pass produced no output — probe run failed",
                depth)
            cleanup_files(cleanup_list)
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        directions = _scan_constraint_directions(calcs_file)
        if not os.getenv('DONT_REMOVE_FILES'):
            os.remove(calcs_file)

        if on_run is not None:
            on_run(assignment, directions)

        # Every strict inequality is False at equality, so observing the
        # target branch with direction=False is our best signal that the
        # assignment held.  Anything else (direction=True, or guid missing
        # from `directions`) means divergence kicked in and the probe did
        # not actually reach the equality case.
        observed = directions.get(target_branch.guid)
        if observed is False:
            if original_taken is True:
                logger.info(
                    "[depth %d] boundary-equality probe SUCCESS for %s — "
                    "direction flipped True->False, consistent with lhs == rhs",
                    depth, _short_ppt(target_branch.ppt))
            else:
                logger.info(
                    "[depth %d] boundary-equality probe SUCCESS for %s — "
                    "direction False (same as original); consistent with "
                    "lhs == rhs but not conclusive (original was already False)",
                    depth, _short_ppt(target_branch.ppt))
            cleanup_files(cleanup_list)
            return BranchFlipResult(True, assignment, current_solver_constraints,
                                    True, solver_status='sat')

        if observed is True:
            logger.info(
                "[depth %d] probe reached %s but direction=True — equality "
                "did NOT hold at runtime (path diverged); trying divergence "
                "fix-up", depth, _short_ppt(target_branch.ppt))
        else:
            logger.info(
                "[depth %d] probe did NOT reach %s (guid missing from "
                "directions) — earlier branch diverged; trying fix-up",
                depth, _short_ppt(target_branch.ppt))

        first_diverging = _find_first_diverging_quick(path_constraints, directions)

        cleanup_files(cleanup_list)

        if first_diverging is None:
            logger.info(
                "[depth %d] no diverging constraint found — boundary-equality "
                "probe gives up on %s", depth, _short_ppt(target_branch.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        seen_ids = {id(c) for c in current_solver_constraints}
        if id(first_diverging) in seen_ids:
            logger.info(
                "[depth %d] already tried to fix diverging constraint %s — "
                "probe gives up", depth, _short_ppt(first_diverging.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        logger.info(
            "[depth %d] first diverging constraint at %s (guid=%s) — "
            "enforcing its original direction and re-solving",
            depth, _short_ppt(first_diverging.ppt), first_diverging.guid)
        current_solver_constraints.append(first_diverging)
        return rec(current_solver_constraints)

    result = rec([])
    if result.flipped_branch:
        logger.info("Probe [mode=%s] finished SUCCESS for %s",
                    mode_tag, _short_ppt(target_branch.ppt))
    else:
        logger.info(
            "Probe [mode=%s] finished WITHOUT success for %s (assignment=%s)",
            mode_tag, _short_ppt(target_branch.ppt),
            "None" if result.assignment is None else "present-but-unconfirmed")
    return result


def flip_switch_case(target_switch: SwitchConstraint,
                     target_case_tag: Optional[int],
                     seed_file: str,
                     path_constraints: Sequence[Constraint],
                     file_mutator: ts.FileMutator,
                     solution_translator: ts.SolutionTranslator,
                     runner: ts.RunnerTy,
                     run_timeout: Optional[int] = None,
                     on_run: Optional[Callable] = None,
                     solver_timeout: Optional[int] = 10000,
                     stop_repair_at: Optional[Callable[[Constraint], bool]] = None,
                     repair: bool = True,
                     ) -> BranchFlipResult:
    """Try to generate an input that makes a switch take a specific case.

    target_case_tag is the explicit case value to target, or None to target
    the default (i.e. a value not matching any explicit case).
    *stop_repair_at* is as in flip_branch.
    """
    logger = ac2_logging.logger("flip branch")
    logger.debug("Targeting switch case %s in %s", target_case_tag, seed_file)

    file_format_suffix = get_file_format(seed_file)

    def rec(current_solver_constraints: List[Constraint]) -> BranchFlipResult:
        with _z3_lock:
            solver = z3.Optimize()
            if solver_timeout is not None:
                solver.set("timeout", solver_timeout)
            switch_expr = cast(z3.BitVecRef, target_switch.expr.expression)

            logger.debug("\nTARGET SWITCH [%d]" % (len(path_constraints) + 1))
            if DUMP_CONSTRAINTS:
                logger.debug(target_switch)

            if target_case_tag is not None:
                solver.add(switch_expr == target_case_tag)
            else:
                # Target the default: value must not match any explicit case
                for case_val in target_switch.cases:
                    solver.add(switch_expr != case_val)

            for acc_constraint in current_solver_constraints:
                logger.debug("\nCONSTRAINT")
                if DUMP_CONSTRAINTS:
                    logger.debug(acc_constraint)
                if _repair_softly(acc_constraint):
                    _add_soft_constraint_to_solver(solver, acc_constraint)
                else:
                    _add_constraint_to_solver(solver, acc_constraint)

            # Same cap as flip_branch_rec — see comment there.
            minimize_exprs = [c.expr.expression for c in current_solver_constraints[:100]]
            if len(path_constraints) < 100:
                minimize_exprs = [switch_expr] + minimize_exprs
            _minimize_file_size_vars(solver, *minimize_exprs,
                                     seed_size=os.path.getsize(seed_file))
            _prefer_string_safe_bytes(solver, *minimize_exprs)
            _model_strlen_vars(solver, *minimize_exprs)
            _bound_float_to_int(solver, switch_expr, *(c.expr.expression for c in current_solver_constraints))

            logger.debug("Asking solver for solution")

            check = solver.check().r
            if check != 1:
                status = 'unsat' if check == -1 else 'unknown'
                logger.error("%s — cannot reach switch case %s",
                             'UNSAT' if status == 'unsat' else 'solver UNKNOWN (timeout/gave up)',
                             target_case_tag)
                shadow = None
                if status == 'unsat' and current_solver_constraints:
                    goal = (switch_expr == target_case_tag if target_case_tag is not None
                            else z3.And(*[switch_expr != v for v in target_switch.cases]))
                    shadow = _shadowing_pins(goal, current_solver_constraints, logger)
                    if shadow:
                        logger.info("unsat: switch case shadowed by %s",
                                    ', '.join(p['ppt'] for p in shadow))
                del solver
                return BranchFlipResult(False, None, current_solver_constraints,
                                        None, solver_status=status, shadowed_by=shadow)

            solution = solver.model()
            assert solution is not None

            assignment = solution_translator.translate(solution)
            # Destroy all Z3 objects under the lock — see comment in flip_branch_rec.
            del solution, solver

        mutated_file = tempfile.mkstemp(suffix=".MUTATEDFILE." + file_format_suffix)
        cleanup_list = [mutated_file]

        file_mutator.mutate(seed_file, mutated_file[1], assignment)

        # Same timeout logic as flip_branch — see comment there.
        if run_timeout is not None:
            calcs_file = _run_calcs_pass_with_timeout(mutated_file[1], runner, run_timeout)
        else:
            calcs_file = runner.calcs_pass(save_params=False, seed_file=mutated_file[1])
        if not calcs_file:
            cleanup_files(cleanup_list)
            return BranchFlipResult(False, None, current_solver_constraints,
                                    None, solver_status='sat')

        directions = _scan_constraint_directions(calcs_file)
        if not os.getenv('DONT_REMOVE_FILES'):
            os.remove(calcs_file)

        if on_run is not None:
            on_run(assignment, directions)

        # The default arm's tag is None, which is also what an unreached
        # switch looks up as; require the switch itself to have executed.
        target_occ = sum(1 for c in path_constraints if c.guid == target_switch.guid)
        observed = (directions.at(target_switch.guid, target_occ)
                    if hasattr(directions, 'at') else directions.get(target_switch.guid))
        reached = target_occ < len(getattr(directions, 'all', {}).get(target_switch.guid, ())) \
            if hasattr(directions, 'all') else target_switch.guid in directions
        if reached and observed == target_case_tag:
            logger.debug("Reached switch case %s!", target_case_tag)
            cleanup_files(cleanup_list)
            return BranchFlipResult(True, assignment, current_solver_constraints,
                                    True, solver_status='sat')

        if not repair:
            logger.info("Target switch case not reached; no repair (one solve, one run)")
            cleanup_files(cleanup_list)
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        logger.info("Target switch case not reached, looking for first diverging constraint")

        first_diverging = _find_first_diverging_quick(path_constraints, directions)

        cleanup_files(cleanup_list)

        if first_diverging is None:
            logger.error("No diverging constraint found, giving up")
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        seen_ids = {id(c) for c in current_solver_constraints}
        if id(first_diverging) in seen_ids:
            logger.error("Already tried to fix diverging constraint %s, giving up "
                         "(occurrences no longer line up with the seed trace)",
                         _short_ppt(first_diverging.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat', stale_divergence=True)

        if stop_repair_at is not None and stop_repair_at(first_diverging):
            logger.info("Diverged at %s, which is outside repair scope -- giving up",
                        _short_ppt(first_diverging.ppt))
            return BranchFlipResult(False, assignment, current_solver_constraints,
                                    None, solver_status='sat')

        logger.debug("First diverging constraint at %s, enforcing original direction",
                     _short_ppt(first_diverging.ppt))
        current_solver_constraints.append(first_diverging)
        return rec(current_solver_constraints)

    return rec([])


# Sentinel: "the caller did not say which direction it wants".  None is a real
# direction for a switch (the default arm), so it cannot double as "unset".
_NO_DIRECTION = object()


def experiment_flip_branch(target_branch: Constraint,
                           seed_file: str,
                           path_constraints: Sequence[Constraint],
                           info: ts.AppInfoForAnalysisTy,
                           file_mutator: ts.FileMutator,
                           solution_translator: ts.SolutionTranslator,
                           runner: ts.RunnerTy,
                           run_timeout: Optional[int] = None,
                           on_run: Optional[Callable] = None,
                           solver_timeout: Optional[int] = 10000,
                           target_direction: object = _NO_DIRECTION,
                           stop_repair_at: Optional[Callable[[Constraint], bool]] = None,
                           forward_repair_depth: int = 32,
                           initial_constraints: Optional[Sequence[Constraint]] = None,
                           repair: bool = True,
                           ) -> BranchFlipResult:
    logger = ac2_logging.logger("flip branch")
    logger.debug("experiment: FLIP BRANCH")

    if isinstance(target_branch, SwitchConstraint) and target_direction is not _NO_DIRECTION:
        # flip_branch() cannot solve a switch -- it returns "not flipped" for one
        # without ever calling Z3.  A caller that knows which arm it wants (the
        # coverage driver does; branches_flip_go picks its own) gets routed to
        # the switch solver instead, otherwise every switch arm is reported as
        # unsatisfiable and the certificate calls it proven dead.
        case_tag = cast(Optional[int], target_direction)
        switch_result = flip_switch_case(target_branch,
                                         case_tag,
                                         seed_file,
                                         path_constraints,
                                         file_mutator,
                                         solution_translator,
                                         runner,
                                         run_timeout,
                                         on_run,
                                         solver_timeout,
                                         stop_repair_at=stop_repair_at,
                                         repair=repair)
        if switch_result.flipped_branch:
            logger.info("[+] Reached switch case %s using seed_file: %s -- assignments: %s",
                        case_tag, _short_path(seed_file), switch_result.assignment)
        return switch_result

    flip_result = flip_branch(target_branch,
                              seed_file,
                              path_constraints,
                              file_mutator,
                              solution_translator,
                              runner,
                              run_timeout,
                              on_run,
                              solver_timeout,
                              stop_repair_at=stop_repair_at,
                              forward_repair_depth=forward_repair_depth,
                              initial_constraints=initial_constraints,
                              repair=repair)
    if flip_result.flipped_branch:
        logger.info("[+] Flipped branch using seed_file: %s -- assignments: %s%s",
                    _short_path(seed_file), flip_result.assignment,
                    " (forward repair, input %s)" % _short_path(flip_result.input_file)
                    if flip_result.input_file else "")
    else:
        logger.debug("unsat_constraints(%d)", len(flip_result.constraints))

    return flip_result


# ---------------------------------------------------------------------------
# State containers for branches_flip_go
# ---------------------------------------------------------------------------

@dataclass
class _FlipConfig:
    """Immutable configuration for a branch-flipper run."""
    info: ts.AppInfoForAnalysisTy
    file_mutator: ts.FileMutator
    solution_translator: ts.SolutionTranslator
    runner: ts.RunnerTy
    run_timeout: Optional[int]
    corpus_dir: str
    timed_out_dir: str
    seed_ext: str
    max_attempts: Optional[int]
    parallelism: ParallelismConfig
    solver_timeout: Optional[int] = 10000


@dataclass
class _RunState:
    """Mutable state accumulated across all rounds."""
    # Set of all branch GUIDs seen across all analyzed seeds (for reporting only).
    seen_guids: Set = field(default_factory=set)
    # guid -> Set[bool|int|None]: directions confirmed covered by at least one
    # seed in the corpus.  Only updated when a flip succeeds or a seed is loaded.
    expr_coverage: Dict = field(default_factory=dict)
    # (seed_file, guid, target_direction) triples already attempted (regardless
    # of outcome).  The solver is deterministic for the same (seed, branch,
    # direction), so retrying would produce the same assignment and the same
    # failure.  Stored here rather than in expr_coverage because a failed
    # attempt does not mean the direction is covered.
    attempted_flips: Set = field(default_factory=set)
    # MD5 digests of every file already saved to the corpus (including the
    # original seeds).  Used to skip mutations that produce a file we already
    # have, e.g. two different assignments that both write all-null bytes.
    seen_content_hashes: Set = field(default_factory=set)
    # (seed_file, frozenset(assignment.items())) pairs already attempted.
    # Keyed on seed_file so the same assignment on different seeds is not elided.
    # Used to skip the mutator entirely when the same (seed, assignment) is retried.
    seen_assignments: Set = field(default_factory=set)
    corpus_count: int = 0
    timed_out_count: int = 0
    total_attempts: int = 0
    total_timed_out: int = 0
    # A "success" is defined as: the target constraint was flipped to the
    # opposite direction from its original runtime value.
    total_successes: int = 0
    # Protects all fields above when flip_parallelism > 1.
    state_lock: threading.Lock = field(default_factory=threading.Lock)


class _RunPassProxy:
    """Per-pass view of _RunState with independent expr_coverage/attempted_flips/seen_assignments.

    All other attribute accesses (state_lock, corpus_count, seen_content_hashes, etc.)
    delegate to the wrapped _RunState, so file-saving and coverage accumulation remain
    shared and lock-protected across both passes.
    """
    _PASS_LOCAL = frozenset({'expr_coverage', 'attempted_flips', 'seen_assignments'})

    def __init__(self, run: '_RunState', expr_coverage: dict,
                 attempted_flips: set, seen_assignments: set) -> None:
        object.__setattr__(self, '_run', run)
        object.__setattr__(self, 'expr_coverage', expr_coverage)
        object.__setattr__(self, 'attempted_flips', attempted_flips)
        object.__setattr__(self, 'seen_assignments', seen_assignments)

    def __getattr__(self, name: str):
        return getattr(object.__getattribute__(self, '_run'), name)

    def __setattr__(self, name: str, value) -> None:
        if name in _RunPassProxy._PASS_LOCAL:
            object.__setattr__(self, name, value)
        else:
            setattr(object.__getattribute__(self, '_run'), name, value)


@dataclass
class _RoundState:
    """Mutable state for a single round, reset each iteration."""
    new_seeds: List[str] = field(default_factory=list)
    successes: int = 0
    unsats_degen: int = 0
    unsats_branch: int = 0
    timed_out: int = 0
    bonus_new_guids: int = 0
    bonus_new_dirs: int = 0


# ---------------------------------------------------------------------------
# branches_flip_go helpers
# ---------------------------------------------------------------------------

def _short_path(path: str) -> str:
    """Return the portion of a file path after '/analysis/', or the basename if not found."""
    marker = '/analysis/'
    idx = path.find(marker)
    return path[idx + len(marker):] if idx != -1 else os.path.basename(path)


def _short_ppt(ppt: str) -> str:
    """Return 'build/…/file@line' extracted from a full ppt string.

    Full ppt format: '<exe>;<abs_path>@<line>:<func>+<offset>'
    Falls back to the full ppt if 'build/' is not found.
    """
    marker = 'build/'
    idx = ppt.find(marker)
    if idx == -1:
        return ppt
    # Drop the ':<func>+<offset>' suffix that follows the path@line portion.
    path_and_line = ppt[idx:]
    colon = path_and_line.rfind(':')
    return path_and_line[:colon] if colon != -1 else path_and_line

def _setup_run_directories(analysis_dir: str,
                           seed_corpus: List[str],
                           logger,
                           ) -> Tuple[str, str]:
    """Create corpus/timed-out directories and copy initial seeds into corpus.

    Returns (corpus_dir, timed_out_dir).
    """
    corpus_dir = os.path.join(analysis_dir, 'flipper_corpus')
    timed_out_dir = os.path.join(analysis_dir, 'timed_out')

    # TODO: archive existing corpus instead of deleting
    for path in (corpus_dir, timed_out_dir):
        if os.path.exists(path):
            shutil.rmtree(path)
        os.makedirs(path)

    logger.info("Corpus directory: %s", corpus_dir)
    logger.info("Timed-out seeds directory: %s", timed_out_dir)

    # Copy all original seeds into the corpus so it represents the full
    # baseline coverage picture.  Seeds whose names match the NNNN.<ext>
    # pattern produced by the flipper get a short content hash appended
    # (e.g. 0000_a1b2.png) so they never collide with newly generated
    # seeds when the input corpus is itself a previous flipper output.
    _numeric_name_re = re.compile(r'^\d+$')
    for seed_file in seed_corpus:
        stem, ext = os.path.splitext(os.path.basename(seed_file))
        if _numeric_name_re.match(stem):
            with open(seed_file, 'rb') as f:
                short_hash = hashlib.md5(f.read()).hexdigest()[:4]
            dest = os.path.join(corpus_dir, f"{stem}_{short_hash}{ext}")
        else:
            dest = os.path.join(corpus_dir, f"{stem}{ext}")
        shutil.copy2(seed_file, dest)
        logger.info("Copied seed to corpus: %s", dest)

    return corpus_dir, timed_out_dir


def _save_corpus_seed(seed_file: str,
                      assignment: ts.Assignment,
                      cfg: _FlipConfig,
                      run: _RunState,
                      logger,
                      label: str = "",
                      ) -> Optional[str]:
    """Mutate seed_file with assignment, write to corpus, return the path.

    Returns None and removes the file if the mutated content is identical to
    a file already in the corpus (detected via MD5).

    Caller must hold run.state_lock.
    """
    assignment_key = (seed_file, frozenset(assignment.items()))
    if assignment_key in run.seen_assignments:
        logger.debug("Skipping already-tried assignment%s: %s",
                     f" (for {label})" if label else "", assignment)
        return None
    run.seen_assignments.add(assignment_key)

    path = os.path.join(cfg.corpus_dir, "%04d.%s" % (run.corpus_count, cfg.seed_ext))
    cfg.file_mutator.mutate(seed_file, path, assignment)

    with open(path, 'rb') as f:
        content_hash = hashlib.md5(f.read()).digest()

    if content_hash in run.seen_content_hashes:
        os.remove(path)
        return None

    run.seen_content_hashes.add(content_hash)
    run.corpus_count += 1
    return path


def _save_timed_out_seed(seed_file: str,
                         cfg: _FlipConfig,
                         run: _RunState,
                         ) -> str:
    """Copy seed_file to the timed-out directory, return the saved path.

    Caller must hold run.state_lock.
    """
    path = os.path.join(cfg.timed_out_dir, "%04d.%s" % (run.timed_out_count, cfg.seed_ext))
    shutil.copy2(seed_file, path)
    run.timed_out_count += 1
    return path


def _on_bonus_run(assignment: ts.Assignment,
                  directions: dict,
                  target_guid: str,
                  seed_file: str,
                  cfg: _FlipConfig,
                  run: _RunState,
                  rnd: _RoundState,
                  logger,
                  target_was_flipped: bool = False,
                  ) -> None:
    """Called after each individual mutated run to capture bonus coverage.

    directions is the flat {guid: direction} from that run's calcs scan.
    For each (guid, direction) pair (excluding target_guid), if the direction
    is not yet in expr_coverage, record it and (when target_was_flipped is
    False) save the mutated file.  When target_was_flipped is True the main
    flip-success path will save the file, so we only update coverage tracking
    here without double-saving.
    """
    logger.debug("_on_bonus_run: %d direction(s) scanned, target=%s",
                 len(directions), target_guid)

    with run.state_lock:
        newly_covered: List[Tuple[str, object]] = []
        for guid, direction in directions.items():
            if guid == target_guid:
                continue
            if direction not in run.expr_coverage.get(guid, set()):
                newly_covered.append((guid, direction))

        if not newly_covered:
            logger.debug("_on_bonus_run: no novel directions found")
            return

        new_guid_count = sum(1 for g, _ in newly_covered if g not in run.expr_coverage)
        for guid, direction in newly_covered:
            run.seen_guids.add(guid)
            run.expr_coverage.setdefault(guid, set()).add(direction)

        rnd.bonus_new_guids += new_guid_count
        rnd.bonus_new_dirs += len(newly_covered) - new_guid_count

        logger.debug("Bonus coverage: %d new direction(s) across %d new guid(s)",
                     len(newly_covered), new_guid_count)

        if target_was_flipped:
            # The target flip succeeded in this same run; the main code will save
            # the file.  Don't double-save it here.
            return

        corpus_path = _save_corpus_seed(seed_file, assignment, cfg, run, logger,
                                        label="bonus coverage")
        if corpus_path is not None:
            rnd.new_seeds.append(corpus_path)
            logger.info("Saved corpus file for bonus coverage: %s", corpus_path)


def _attempt_switch_target(target_branch: SwitchConstraint,
                           seed_file: str,
                           path_constraints: Sequence[Constraint],
                           cfg: _FlipConfig,
                           run: _RunState,
                           rnd: _RoundState,
                           logger,
                           ) -> bool:
    """Try each uncovered case of *target_branch*.

    Returns True if max_attempts was exceeded (caller should stop the round).
    """
    guid = target_branch.guid
    all_case_tags = list(target_branch.cases) + [None]
    all_tags_set = set(target_branch.cases) | {None}

    # Fast path: every case is either already covered or already attempted from this seed.
    with run.state_lock:
        covered = run.expr_coverage.get(guid, set())
        attempted = {tag for tag in all_tags_set if (seed_file, guid, tag) in run.attempted_flips}
        if all_tags_set <= (covered | attempted):
            logger.debug("Switch %s (guid=%s): all cases already covered or attempted, skipping",
                         _short_ppt(target_branch.ppt), guid)
            return False

    if cfg.parallelism.switch_parallelism <= 1:
        for idx, case_tag in enumerate(all_case_tags):
            with run.state_lock:
                if case_tag in run.expr_coverage.get(guid, set()):
                    continue

                attempt_key = (seed_file, guid, case_tag)
                if attempt_key in run.attempted_flips:
                    logger.debug("Switch %s (guid=%s) case %s already attempted from this seed, skipping",
                                 _short_ppt(target_branch.ppt), guid, case_tag)
                    continue

                covered = run.expr_coverage.get(guid, set())
                remaining = sum(
                    1 for t in all_case_tags[idx + 1:]
                    if t not in covered and (seed_file, guid, t) not in run.attempted_flips
                )

                run.total_attempts += 1
                if cfg.max_attempts is not None and run.total_attempts > cfg.max_attempts:
                    logger.info("Reached max attempts (%d), stopping.", cfg.max_attempts)
                    return True

            logger.info("Targeting switch %s case %s [%d remaining]",
                        _short_ppt(target_branch.ppt), case_tag, remaining)

            def on_run(assignment: ts.Assignment, directions: dict,
                       _case_tag=case_tag) -> None:
                target_was_flipped = directions.get(guid) == _case_tag
                _on_bonus_run(assignment, directions, guid, seed_file, cfg, run, rnd, logger,
                              target_was_flipped=target_was_flipped)

            try:
                result = flip_switch_case(target_branch, case_tag, seed_file,
                                          path_constraints,
                                          cfg.file_mutator, cfg.solution_translator,
                                          cfg.runner, cfg.run_timeout,
                                          on_run=on_run,
                                          solver_timeout=cfg.solver_timeout)
            except RunTimedOut:
                with run.state_lock:
                    saved = _save_timed_out_seed(seed_file, cfg, run)
                    rnd.timed_out += 1
                    run.attempted_flips.add(attempt_key)
                logger.warning("Timed out processing switch case %s @ %s "
                               "(seed: %s, constraint: %s, saved to: %s)",
                               case_tag, _short_ppt(target_branch.ppt), seed_file, target_branch, saved)
                continue
            except Exception:
                logger.exception("Couldn't run experiment on switch %s case %s",
                                 target_branch, case_tag)
                continue

            with run.state_lock:
                run.attempted_flips.add(attempt_key)

                if result.flipped_branch:
                    assert result.solver is not None
                    run.expr_coverage.setdefault(guid, set()).add(case_tag)
                    rnd.successes += 1
                    corpus_path = _save_corpus_seed(seed_file, result.assignment, cfg, run, logger,
                                                   label=f"switch {_short_ppt(target_branch.ppt)} case {case_tag}")
                    if corpus_path is not None:
                        rnd.new_seeds.append(corpus_path)
                        logger.info("Saved corpus file for switch case %s: %s", case_tag, corpus_path)
                    else:
                        logger.debug("Skipping duplicate corpus file for switch %s case %s",
                                     _short_ppt(target_branch.ppt), case_tag)
                else:
                    if not result.constraints:
                        # Degenerate failure: the solver found an assignment but running
                        # the mutated file produced no diverging constraint.  This is the
                        # general signal that the mutation was a no-op — the mutator
                        # silently skipped all assigned bytes because they fall in
                        # format-protected regions (e.g. CRC, chunk-type, or length
                        # fields in PNG).  Other formats extend this by adding their own
                        # skip logic to the file mutator/parser.
                        rnd.unsats_degen += 1
                    else:
                        rnd.unsats_branch += 1

        return False

    # Parallel path: all cases submitted concurrently.
    exhausted_event = threading.Event()

    def _attempt_one_case(case_tag) -> None:
        if exhausted_event.is_set():
            return

        with run.state_lock:
            if case_tag in run.expr_coverage.get(guid, set()):
                return

            attempt_key = (seed_file, guid, case_tag)
            if attempt_key in run.attempted_flips:
                logger.debug("Switch %s (guid=%s) case %s already attempted from this seed, skipping",
                             _short_ppt(target_branch.ppt), guid, case_tag)
                return

            run.total_attempts += 1
            if cfg.max_attempts is not None and run.total_attempts > cfg.max_attempts:
                logger.info("Reached max attempts (%d), stopping.", cfg.max_attempts)
                exhausted_event.set()
                return

        logger.info("Targeting switch %s case %s",
                    _short_ppt(target_branch.ppt), case_tag)

        def on_run(assignment: ts.Assignment, directions: dict,
                   _case_tag=case_tag) -> None:
            target_was_flipped = directions.get(guid) == _case_tag
            _on_bonus_run(assignment, directions, guid, seed_file, cfg, run, rnd, logger,
                          target_was_flipped=target_was_flipped)

        try:
            result = flip_switch_case(target_branch, case_tag, seed_file,
                                      path_constraints,
                                      cfg.file_mutator, cfg.solution_translator,
                                      cfg.runner, cfg.run_timeout,
                                      on_run=on_run,
                                      solver_timeout=cfg.solver_timeout)
        except RunTimedOut:
            with run.state_lock:
                saved = _save_timed_out_seed(seed_file, cfg, run)
                rnd.timed_out += 1
                run.attempted_flips.add(attempt_key)
            logger.warning("Timed out processing switch case %s @ %s "
                           "(seed: %s, constraint: %s, saved to: %s)",
                           case_tag, _short_ppt(target_branch.ppt), seed_file, target_branch, saved)
            return
        except Exception:
            logger.exception("Couldn't run experiment on switch %s case %s",
                             target_branch, case_tag)
            return

        with run.state_lock:
            run.attempted_flips.add(attempt_key)

            if result.flipped_branch:
                assert result.solver is not None
                run.expr_coverage.setdefault(guid, set()).add(case_tag)
                rnd.successes += 1
                corpus_path = _save_corpus_seed(seed_file, result.assignment, cfg, run, logger,
                                               label=f"switch {_short_ppt(target_branch.ppt)} case {case_tag}")
                if corpus_path is not None:
                    rnd.new_seeds.append(corpus_path)
                    logger.info("Saved corpus file for switch case %s: %s", case_tag, corpus_path)
                else:
                    logger.debug("Skipping duplicate corpus file for switch %s case %s",
                                 _short_ppt(target_branch.ppt), case_tag)
            else:
                if not result.constraints:
                    rnd.unsats_degen += 1
                else:
                    rnd.unsats_branch += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=cfg.parallelism.switch_parallelism) as executor:
        list(executor.map(_attempt_one_case, all_case_tags))

    return exhausted_event.is_set()


def _attempt_binary_target(target_branch: Constraint,
                           seed_file: str,
                           path_constraints: Sequence[Constraint],
                           cfg: _FlipConfig,
                           run: _RunState,
                           rnd: _RoundState,
                           logger,
                           ) -> bool:
    """Try to flip *target_branch* (a binary branch).

    Returns True if max_attempts was exceeded (caller should stop the round).
    """
    guid = target_branch.guid
    current_dir = target_branch.runtime_boolean_value()
    target_dir = not current_dir

    with run.state_lock:
        if target_dir in run.expr_coverage.get(guid, set()):
            logger.debug("Branch %s (guid=%s) direction=%s already covered, skipping",
                         _short_ppt(target_branch.ppt), guid, target_dir)
            return False

        attempt_key = (seed_file, guid, target_dir)
        if attempt_key in run.attempted_flips:
            logger.debug("Branch %s (guid=%s) direction=%s already attempted from this seed, skipping",
                         _short_ppt(target_branch.ppt), guid, target_dir)
            return False

        run.total_attempts += 1
        if cfg.max_attempts is not None and run.total_attempts > cfg.max_attempts:
            logger.info("Reached max attempts (%d), stopping.", cfg.max_attempts)
            return True

    def on_run(assignment: ts.Assignment, directions: dict) -> None:
        target_was_flipped = _target_was_flipped_quick(target_branch, directions)
        _on_bonus_run(assignment, directions, guid, seed_file, cfg, run, rnd, logger,
                      target_was_flipped=target_was_flipped)

    try:
        result = experiment_flip_branch(target_branch, seed_file, path_constraints,
                                        cfg.info, cfg.file_mutator,
                                        cfg.solution_translator, cfg.runner,
                                        cfg.run_timeout,
                                        on_run=on_run,
                                        solver_timeout=cfg.solver_timeout)
    except RunTimedOut:
        with run.state_lock:
            saved = _save_timed_out_seed(seed_file, cfg, run)
            rnd.timed_out += 1
            run.attempted_flips.add(attempt_key)
        logger.warning("Timed out processing branch @ %s "
                       "(seed: %s, constraint: %s, saved to: %s)",
                       _short_ppt(target_branch.ppt), seed_file, target_branch, saved)
        return False
    except Exception:
        logger.exception("Couldn't run experiment on target branch %s", target_branch)
        return False

    with run.state_lock:
        run.attempted_flips.add(attempt_key)

        if result.flipped_branch:
            assert result.solver is not None
            run.expr_coverage.setdefault(guid, set()).add(target_dir)
            rnd.successes += 1
            corpus_path = _save_corpus_seed(seed_file, result.assignment, cfg, run, logger,
                                           label=f"branch {_short_ppt(target_branch.ppt)}")
            if corpus_path is not None:
                rnd.new_seeds.append(corpus_path)
                logger.info("Saved corpus file: %s", corpus_path)
            else:
                logger.debug("Skipping duplicate corpus file for branch %s", _short_ppt(target_branch.ppt))
        else:
            if not result.constraints:
                # Degenerate failure: solver found bytes but the mutator skipped them
                # (format-protected regions).
                rnd.unsats_degen += 1
            else:
                rnd.unsats_branch += 1

    # Boundary-equality probe: for strict inequality branches (< > UGT ULT
    # SGT SLT), the equality case sits on the non-flipped side of the
    # comparison and is invisible to plain boolean flipping — so probe it
    # as an additional single-shot candidate.  Keep/toss is decided by the
    # bonus-coverage path inside on_run (same as other non-target runs).
    #
    # Two modes are tried per branch:
    #   - natural: solver is free to pick any lhs == rhs (often picks zero)
    #   - nonzero: also asserts lhs != 0 to force non-zero equality, which
    #     matters when an earlier `== 0` branch short-circuits the region
    #     of interest.
    if strict_inequality_operands(
            cast(z3.BoolRef, target_branch.expr.expression)) is None:
        return False

    for require_nonzero, key_suffix, label_suffix in (
            (False, '__boundary_eq',    'boundary-eq'),
            (True,  '__boundary_eq_nz', 'boundary-eq-nz'),
    ):
        eq_attempt_key = (seed_file, guid, key_suffix)
        with run.state_lock:
            if eq_attempt_key in run.attempted_flips:
                continue
            run.total_attempts += 1
            if cfg.max_attempts is not None and run.total_attempts > cfg.max_attempts:
                logger.info("Reached max attempts (%d), stopping.", cfg.max_attempts)
                return True

        def on_eq_run(assignment: ts.Assignment, directions: dict) -> None:
            # The probe does not define a "target direction", so we always
            # treat it as a non-flipping run — _on_bonus_run will save the
            # file iff it uncovered novel (guid, direction) coverage.
            _on_bonus_run(assignment, directions, guid, seed_file, cfg, run, rnd, logger,
                          target_was_flipped=False)

        try:
            eq_result = probe_branch_equality(target_branch, seed_file, path_constraints,
                                              cfg.file_mutator, cfg.solution_translator,
                                              cfg.runner, cfg.run_timeout,
                                              on_run=on_eq_run,
                                              solver_timeout=cfg.solver_timeout,
                                              require_nonzero=require_nonzero)
        except RunTimedOut:
            with run.state_lock:
                saved = _save_timed_out_seed(seed_file, cfg, run)
                rnd.timed_out += 1
                run.attempted_flips.add(eq_attempt_key)
            logger.warning("Timed out processing %s probe @ %s "
                           "(seed: %s, constraint: %s, saved to: %s)",
                           label_suffix, _short_ppt(target_branch.ppt),
                           seed_file, target_branch, saved)
            continue
        except Exception:
            logger.exception("Couldn't run %s probe on %s", label_suffix, target_branch)
            continue

        with run.state_lock:
            run.attempted_flips.add(eq_attempt_key)

            if eq_result.flipped_branch:
                # Probe reached the target with direction consistent with
                # equality.  Treat it as a success and save the mutated file to
                # the corpus.  expr_coverage.add(False) is safe even when False
                # was already covered — set semantics make it a no-op.
                assert eq_result.assignment is not None
                run.expr_coverage.setdefault(guid, set()).add(False)
                rnd.successes += 1
                corpus_path = _save_corpus_seed(
                    seed_file, eq_result.assignment, cfg, run, logger,
                    label=f"{label_suffix} {_short_ppt(target_branch.ppt)}")
                if corpus_path is not None:
                    rnd.new_seeds.append(corpus_path)
                    logger.info("Saved corpus file for %s probe: %s",
                                label_suffix, corpus_path)
                else:
                    logger.debug("Skipping duplicate corpus file for %s probe on %s",
                                 label_suffix, _short_ppt(target_branch.ppt))
            elif eq_result.assignment is None:
                # UNSAT or degenerate at every recursion depth — count as degen.
                rnd.unsats_degen += 1
            else:
                # Ran but couldn't confirm equality held (divergence we
                # couldn't fix).  Count toward unsats_branch so the round
                # summary reflects an attempt that didn't bear fruit.
                rnd.unsats_branch += 1

    return False


def branches_flip_go(info: ts.AppInfoForAnalysisTy,
                     seed_corpus: List[str],
                     runner: ts.RunnerTy,
                     target: Optional[str],
                     analysis_dir: Optional[str] = None,
                     max_rounds: Optional[int] = None,
                     max_attempts: Optional[int] = None,
                     position_filter: FlipPositionFilter = None,
                     parallelism: ParallelismConfig = None,
                     force_calcs: bool = False,
                     use_structured_mutator: bool = False,
                     structured_mutator_only: bool = False,
                     solver_timeout: Optional[int] = 10000,
                     ) -> Tuple[List[BranchFlipResult], List[BranchFlipResult]]:
    if parallelism is None:
        parallelism = ParallelismConfig()
    if position_filter is None:
        position_filter = FlipPositionFilter()
    flip_at = position_filter.flip_at
    flip_after = position_filter.flip_after
    flip_before = position_filter.flip_before
    logger = ac2_logging.logger("branch flipper")

    solution_translator = app_info.get_solution_translator(info)

    # Structured mutators (PNG CRC recomputation, HTTP reassembly, etc.) are
    # opt-in via use_structured_mutator.  Always build the active mutator from
    # a raw (no structured flags) config so that AppInfo fields like
    # use_png_mutator=True don't activate the structured path silently.
    raw_info = info.update(use_png_mutator=False, use_http_mutator=False,
                           use_zip_mutator=False)
    file_mutator: ts.FileMutator = FileMutatorRaw(raw_info)

    # Per-round dual-mutator strategy: when a structured mutator is explicitly
    # requested, each round runs a raw-mutation pass first (so that
    # error-handling paths are reachable) and then immediately runs a second
    # pass with the structured mutator before moving on to the next round.
    has_structured_mutator = use_structured_mutator and (
        getattr(info, 'use_png_mutator', False) or
        getattr(info, 'use_http_mutator', False) or
        getattr(info, 'use_zip_mutator', False)
    )
    if has_structured_mutator:
        structured_mutator: Optional[ts.FileMutator] = app_info.get_file_mutator(info)
        logger.info("Dual-mutator enabled: each round runs a raw pass then a structured pass.")
    else:
        structured_mutator = None
        if structured_mutator_only:
            logger.error("No structured mutator available for this format — nothing to do.")
            return 0

    # Compute the per-run timeout for mutated-seed executions.
    #
    # Solver-generated inputs can trigger infinite loops in the instrumented
    # binary (e.g. a loop whose bound we couldn't model).  We use hard_timeout
    # directly from the AppInfo as the ceiling for get_points_of_interest.
    # Set info.hard_timeout to control how long we wait before giving up.
    #
    # If info doesn't carry hard_timeout (e.g. ServerInfo), the timeout
    # mechanism is disabled.
    if flip_at is not None or flip_after is not None or flip_before is not None:
        if max_rounds != 1:
            logger.info("Position filter active — forcing max_rounds=1")
        max_rounds = 1

    hard_to = getattr(info, 'hard_timeout', None)
    if isinstance(hard_to, int):
        run_timeout: Optional[int] = hard_to
        logger.info("Per-run timeout for mutated seeds: %d s (hard_timeout)", run_timeout)
    else:
        run_timeout = None
        logger.info("No hard_timeout on info — run timeout disabled")

    seed_ext = get_file_format(seed_corpus[0])
    if analysis_dir is None:
        analysis_dir = os.path.dirname(info.seed_file)

    corpus_dir, timed_out_dir = _setup_run_directories(analysis_dir, seed_corpus, logger)

    run = _RunState()

    # Pre-populate the content hash set with the initial seeds so that a
    # solver-generated file identical to an original seed is recognised as a
    # duplicate and discarded.
    for seed_file in seed_corpus:
        with open(seed_file, 'rb') as f:
            run.seen_content_hashes.add(hashlib.md5(f.read()).digest())

    cfg = _FlipConfig(
        info=info,
        file_mutator=file_mutator,
        solution_translator=solution_translator,
        runner=runner,
        run_timeout=run_timeout,
        corpus_dir=corpus_dir,
        timed_out_dir=timed_out_dir,
        seed_ext=seed_ext,
        max_attempts=max_attempts,
        parallelism=parallelism,
        solver_timeout=solver_timeout,
    )

    # seed → path of its .calcs file (populated by _prescan_seed, persists across rounds).
    # No Z3 objects are stored here; constraints are loaded on-demand during flipping.
    seed_to_calcs: Dict[str, str] = {}

    current_corpus: List[str] = list(seed_corpus)

    # Seeds to iterate over in the current round. Starts as the initial corpus;
    # each subsequent round processes only the seeds produced by the previous
    # round. There is no point re-examining older seeds — their branches were
    # already attempted and expr_coverage already reflects their contribution.
    seeds_to_flip: List[str] = list(seed_corpus)
    round_num = 0

    while True:
        round_num += 1
        rnd = _RoundState()

        seeds_to_flip.sort(key=os.path.getsize)

        # Snapshot GUIDs before loading so we can report how many new branches
        # the round's seeds introduced.
        guids_before = set(run.seen_guids)

        # Pre-scan any seeds not yet processed: resolve/create the .calcs file and
        # do a lightweight (no-Z3) direction scan to update coverage and seen_guids.
        # Z3 constraint parsing is deferred to the flip phase so that memory stays
        # bounded — constraints are loaded per-seed and discarded after use.
        seeds_to_prescan = [sf for sf in seeds_to_flip if sf not in seed_to_calcs]
        if seeds_to_prescan:
            _prescan_count = [0]
            _prescan_lock = threading.Lock()
            _prescan_total = len(seeds_to_prescan)

            def _prescan_seed(seed_file: str) -> None:
                cur_info = runner.info.for_seed_file(seed_file)
                default_calcs = get_calcs_file_path(cur_info)
                desired_calcs = os.path.join(os.path.dirname(seed_file),
                                             os.path.basename(default_calcs))

                if os.path.exists(desired_calcs) and not force_calcs:
                    calcs_file = desired_calcs
                else:
                    logger.info("Running calcs pass for seed: %s", seed_file)
                    calcs_file = runner.calcs_pass(save_params=False, seed_file=seed_file)
                    if not calcs_file:
                        raise RuntimeError("Couldn't run calcs pass for %s" % seed_file)
                    if os.path.abspath(calcs_file) != os.path.abspath(desired_calcs):
                        shutil.move(calcs_file, desired_calcs)
                        calcs_file = desired_calcs
                        logger.debug("Saved calcs to %s", calcs_file)

                directions = _scan_constraint_directions(calcs_file)

                with _prescan_lock:
                    _prescan_count[0] += 1
                    remaining = _prescan_total - _prescan_count[0]
                    logger.info("Scanned [%d/%d] %s (%d remaining)",
                                _prescan_count[0], _prescan_total,
                                os.path.basename(seed_file), remaining)
                    seed_to_calcs[seed_file] = calcs_file
                    for guid, direction in directions.items():
                        run.seen_guids.add(guid)
                        run.expr_coverage.setdefault(guid, set()).add(direction)

            with concurrent.futures.ThreadPoolExecutor(max_workers=parallelism.calcs_parallelism) as pool:
                list(pool.map(_prescan_seed, seeds_to_prescan))

        new_guids = run.seen_guids - guids_before

        logger.info("Round %d: %d seeds, %d unique branches (%d new)",
                    round_num, len(current_corpus), len(run.seen_guids), len(new_guids))

        def _load_z3_for_seed(seed_file: str) -> List[Constraint]:
            """Load full Z3 constraints for one seed. Caller should del the result after use."""
            calcs_file = seed_to_calcs[seed_file]
            if flip_at is not None:
                constraint_limit: Optional[int] = flip_at + 1
            elif flip_before is not None:
                constraint_limit = flip_before
            else:
                constraint_limit = None
            logger.debug("Loading Z3 constraints for %s", os.path.basename(seed_file))
            with _z3_lock:
                poi = get_ordered_constraints(calcs_file, constraint_limit=constraint_limit)
            return [p for p in poi if isinstance(p, Constraint)]

        def _run_flip_pass(seeds_for_pass: List[str],
                           pass_run, pass_cfg) -> bool:
            """Flip all targets in seeds_for_pass.

            Loads Z3 constraints for each seed on-demand and discards them after
            use so memory stays bounded regardless of corpus size.

            pass_run is either _RunState or _RunPassProxy; pass_cfg is the
            _FlipConfig for this pass (carries the correct file_mutator).
            Returns True if max_attempts was exhausted (caller should stop)."""
            if cfg.parallelism.flip_parallelism <= 1:
                exhausted = False
                for seed_file in seeds_for_pass:
                    constraints = _load_z3_for_seed(seed_file)
                    try:
                        logger.debug("Processing %d constraints from seed %s", len(constraints), seed_file)
                        for i in range(len(constraints) - 1, -1, -1):
                            if flip_at is not None:
                                if i != flip_at:
                                    continue
                            else:
                                if flip_after is not None and i <= flip_after:
                                    continue
                                if flip_before is not None and i >= flip_before:
                                    continue

                            target_branch = constraints[i]
                            path_constraints = constraints[:i]

                            if isinstance(target_branch, SwitchConstraint):
                                exhausted = _attempt_switch_target(
                                    target_branch, seed_file, path_constraints, pass_cfg, pass_run, rnd, logger)
                            else:
                                exhausted = _attempt_binary_target(
                                    target_branch, seed_file, path_constraints, pass_cfg, pass_run, rnd, logger)

                            if exhausted:
                                break
                    finally:
                        del constraints
                    if exhausted:
                        break
                return exhausted

            # Parallel path: each seed is processed by a dedicated thread.
            exhausted_event = threading.Event()

            def _process_seed(seed_file: str) -> None:
                constraints = _load_z3_for_seed(seed_file)
                try:
                    logger.debug("Processing %d constraints from seed %s", len(constraints), seed_file)
                    for i in range(len(constraints) - 1, -1, -1):
                        if exhausted_event.is_set():
                            break
                        if flip_at is not None:
                            if i != flip_at:
                                continue
                        else:
                            if flip_after is not None and i <= flip_after:
                                continue
                            if flip_before is not None and i >= flip_before:
                                continue

                        target_branch = constraints[i]
                        path_constraints = constraints[:i]

                        if isinstance(target_branch, SwitchConstraint):
                            exhausted = _attempt_switch_target(
                                target_branch, seed_file, path_constraints, pass_cfg, pass_run, rnd, logger)
                        else:
                            exhausted = _attempt_binary_target(
                                target_branch, seed_file, path_constraints, pass_cfg, pass_run, rnd, logger)

                        if exhausted:
                            exhausted_event.set()
                            break
                finally:
                    del constraints

            with concurrent.futures.ThreadPoolExecutor(max_workers=cfg.parallelism.flip_parallelism) as executor:
                list(executor.map(_process_seed, seeds_for_pass))

            return exhausted_event.is_set()

        # Each pass gets its own proxy so expr_coverage/attempted_flips/seen_assignments
        # are independent, while corpus_count, seen_content_hashes, state_lock, etc.
        # are shared through the proxy's delegation to the underlying _RunState.
        def _make_pass_proxy():
            return _RunPassProxy(
                run,
                expr_coverage={g: set(ds) for g, ds in run.expr_coverage.items()},
                attempted_flips=set(run.attempted_flips),
                seen_assignments=set(run.seen_assignments),
            )

        active_passes = []

        if structured_mutator_only:
            logger.debug("Round %d: running structured-mutator pass only.", round_num)
            structured_proxy = _make_pass_proxy()
            structured_cfg = dataclass_replace(cfg, file_mutator=structured_mutator)
            active_passes.append(structured_proxy)
            attempts_exhausted = _run_flip_pass(seeds_to_flip, structured_proxy, structured_cfg)

        elif structured_mutator is not None and parallelism.parallel_passes:
            logger.debug("Round %d: running raw and structured passes in parallel.", round_num)
            raw_proxy = _make_pass_proxy()
            raw_cfg = dataclass_replace(cfg, file_mutator=file_mutator)
            structured_proxy = _make_pass_proxy()
            structured_cfg = dataclass_replace(cfg, file_mutator=structured_mutator)
            active_passes.extend([raw_proxy, structured_proxy])

            raw_exhausted_box = [False]
            structured_exhausted_box = [False]

            def _run_raw():
                raw_exhausted_box[0] = _run_flip_pass(seeds_to_flip, raw_proxy, raw_cfg)

            def _run_structured():
                structured_exhausted_box[0] = _run_flip_pass(seeds_to_flip, structured_proxy, structured_cfg)

            t_raw = threading.Thread(target=_run_raw)
            t_structured = threading.Thread(target=_run_structured)
            t_raw.start()
            t_structured.start()
            t_raw.join()
            t_structured.join()

            attempts_exhausted = raw_exhausted_box[0] or structured_exhausted_box[0]

        else:
            raw_proxy = _make_pass_proxy()
            raw_cfg = dataclass_replace(cfg, file_mutator=file_mutator)
            active_passes.append(raw_proxy)
            attempts_exhausted = _run_flip_pass(seeds_to_flip, raw_proxy, raw_cfg)

            if structured_mutator is not None and not attempts_exhausted:
                logger.debug("Round %d: starting structured-mutator pass.", round_num)
                structured_proxy = _make_pass_proxy()
                structured_cfg = dataclass_replace(cfg, file_mutator=structured_mutator)
                attempts_exhausted = _run_flip_pass(seeds_to_flip, structured_proxy, structured_cfg)
                active_passes.append(structured_proxy)

        # Merge all pass-local coverage/attempt state back into run.
        for proxy in active_passes:
            for guid, dirs in proxy.expr_coverage.items():
                run.expr_coverage.setdefault(guid, set()).update(dirs)
            run.attempted_flips.update(proxy.attempted_flips)
            run.seen_assignments.update(proxy.seen_assignments)

        run.total_successes += rnd.successes
        run.total_timed_out += rnd.timed_out

        logger.info(
            "Round %d:\n"
            "  %-20s %d\n"
            "  %-20s %d\n"
            "  %-20s %d\n"
            "  %-20s %d\n"
            "  %-20s %d\n"
            "  %-20s %d",
            round_num,
            "Flipped:",          rnd.successes,
            "UnsatDegen:",       rnd.unsats_degen,
            "UnsatBranch:",      rnd.unsats_branch,
            "TimedOut:",         rnd.timed_out,
            "BonusNewGuids:",    rnd.bonus_new_guids,
            "BonusNewDirs:",     rnd.bonus_new_dirs,
        )

        if attempts_exhausted:
            break

        if not rnd.new_seeds:
            logger.info("No new seeds produced in round %d, stopping.", round_num)
            break
        else:
            logger.info("Round %d produced %d new seed(s), continuing to next round.",
                        round_num, len(rnd.new_seeds))
            logger.debug("New seeds: %s", [os.path.basename(s) for s in rnd.new_seeds])

        # Clean up calcs files produced for the seeds processed this round.
        # They live in corpus_dir alongside the seed files and are no longer
        # needed once loaded into seed_to_constraints.
        for fname in os.listdir(corpus_dir):
            if fname.endswith('.calcs'):
                os.remove(os.path.join(corpus_dir, fname))

        if max_rounds is not None and round_num >= max_rounds:
            logger.info("Reached max rounds (%d), stopping.", max_rounds)
            break

        current_corpus.extend(rnd.new_seeds)
        seeds_to_flip = rnd.new_seeds

    logger.info(
        "Done:\n"
        "  %-20s %d\n"
        "  %-20s %d\n"
        "  %-20s %d\n"
        "  %-20s %d\n"
        "  %-20s %d\n"
        "  %-20s %d\n"
        "  %-20s %d",
        "InitialSeeds:",      len(seed_corpus),
        "Rounds:",            round_num,
        "Attempts:",          run.total_attempts,
        "UniqueBranches:",    len(run.seen_guids),
        "NewGUIDsLastRound:", len(new_guids),
        "TotalFlipped:",      run.total_successes,
        "TotalTimedOut:",     run.total_timed_out,
    )
    return run.total_successes
