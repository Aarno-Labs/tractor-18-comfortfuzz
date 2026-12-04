"""The coverage-driven exploration loop.

Deterministic and AI-free.  The objective is branch coverage, not bug finding,
which changes three things relative to ``branches_flip_go``:

  * targets are keyed on source site, not symbolic expression, so a branch is
    solved once rather than once per expression that reaches it;
  * loop instances are attempted shallowest-first with escalation, rather than
    deepest-first with a single attempt;
  * the loop terminates on coverage saturation -- a round that covers no new
    (site, direction) pair -- and emits a certificate saying what is left.
"""
import gc
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time as _time

from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

import ac2_logging

from util.app_info import app_info
from util.comfort_json import json_file_complete
from util.dfsan import get_ordered_constraints
from util.experiment_util import get_calcs_file_path
from util.file_mutators import FileMutatorRaw
from util.sinks import Constraint
from util.utils import get_file_format
import util.types as ts
from util.paths import LLVM_COV

from experiments.branch_flipper.branch_flipper import experiment_flip_branch
from experiments.branch_flipper.flipper_util.config import RunTimedOut

from experiments.coverage_driver import bootstrap as bootstrap_mod
from experiments.coverage_driver import presume as presume_mod
from experiments.coverage_driver.schedule import (
    Attempt, Plan, drop_escalations, plan_seed, signatures_from_calcs,
)
from experiments.coverage_driver.sites import all_directions, scan_calcs
from experiments.coverage_driver.worklist import (
    OUTCOME_DIVERGED, OUTCOME_ERROR, OUTCOME_SOLVED, OUTCOME_TIMEOUT,
    OUTCOME_UNSAT, SiteCoverage, Target,
)


class DriverConfig(NamedTuple):
    max_rounds: Optional[int] = None
    max_attempts: Optional[int] = None
    max_instances_per_site: int = 1
    max_prefix: Optional[int] = None
    ignore_site_regex: Optional[str] = None
    # Only sites whose source path matches are attempted (after the ignore
    # regex).  Narrows the solver budget to the code under study, e.g.
    # transports/ and indexer.c in libgit2, instead of every tainted site in
    # the library.
    include_site_regex: Optional[str] = None
    # Direction-level scope (needs site_identity 'id'): a JSON file
    # {"targets": [[inst, direction], ...]} naming the only (DFSan instruction
    # id, direction) pairs worth an attempt; direction is true/false, a case
    # value, or null for a switch default.  The DFSan view of "missing" is
    # wider than the coverage view (a direction taken only with an untainted
    # condition is never recorded, so it stays missing for ever): on json-h
    # 140 of 320 attempts went to json.h:521 True, covered in llvm-cov.  With
    # a target file only seeds that reach a target are planned, only targets
    # are attempted, and a rerun is harvested exactly when it takes a target.
    target_file: Optional[str] = None
    # Where divergence repair gives up.  None (the default) keeps the old
    # behaviour of stopping at any site the ignore regex excludes.  That
    # conflates two scopes: sites not worth *attempting* (the harness, deps)
    # and sites whose formula is not worth *enforcing* (hash cores).  A
    # harness length check is a one-line repair; measured on libgit2 packfile
    # 110/400 attempts gave up at the harness's `size == 0` guard after the
    # solver answered a length constraint with an empty file.
    stop_repair_regex: Optional[str] = None
    # Breadth over depth within a round: once a (site, direction) has come
    # back UNSAT from this many seeds, later attempts on it from other seeds
    # are deferred until every other direction had its turn, and run only
    # with budget left over.  Attempts are planned seed-major, so one check
    # that every seed reaches with the same unsatisfiable formula otherwise
    # eats the round: libgit2 packfile spent 95 of 200 attempts on
    # indexer.c:657 and reached 16 of 73 missing directions.  None disables.
    unsat_defer: Optional[int] = 3
    # Global queue only: when the queue runs dry, the attempts unsat_defer skipped
    # go back in with the limit doubled, until none is left (or the caller's
    # time cap ends the run).  Without it a run ends with thousands of attempts
    # never made (2026-11-19: lodepng 1813, hiredis 8357, after 2-3 rounds).
    unsat_defer_retry: bool = False
    # Global queue only: the first pass tries every target once (one seed, one solve, one run,
    # no divergence repair).  When the queue is empty the attempts set aside go back in with
    # unsat_defer as the limit and repair on, including the first-pass attempts whose run left
    # the path.  2026-11-20: 35 of 36 productive pilot attempts were the first on their target
    # and 31 needed no repair rerun, while later attempts took 63-77% of the solving time.
    first_pass_once: bool = False
    # Global queue only: a target that a seed reaches only beyond max_prefix is not dropped.
    # It gets one try (one solve, one run, no repair) from the seed that reaches it most
    # shallowly, after every target within the limit had its first try and only when none of
    # those attempted it.  2026-11-20: max_prefix dropped 1,791 occurrences on lodepng, 1,171
    # on lil and 930 on bzip2; on lodepng 112 coverable directions never got an attempt.
    deep_once: bool = False
    # Global queue only: attempts in flight at once (each is a forked child, so attempt_timeout
    # must be set; carry_pins forces 1).  2026-11-20: hiredis spent 3/4 of its solving time
    # waiting on one child at a time.
    attempt_jobs: int = 1
    # Attempts per round.  Without it round 1 spends the whole max_attempts
    # budget on the initial corpus (seed-major planning: 26 libgit2
    # download-refs seeds consumed a 220 cap) and the inputs that round
    # produced -- flip solutions, harvested reruns, re-seeds from stale
    # divergences -- are never attempted from.  When the round budget is
    # hit, the seeds not yet planned carry over to the next round behind
    # that round's new inputs; attempts already made on a partly planned
    # seed are not repeated.  None = unbounded (old behaviour).
    round_attempts: Optional[int] = None
    solver_timeout: Optional[int] = 10000
    run_timeout: Optional[int] = None
    # Wall-clock ceiling per flip attempt, in seconds (None = unbounded, run
    # in-process).  The z3 timeout bounds only solver.check(); formula
    # construction and the divergence-repair recursion run unbounded in
    # Python.  Measured on libgit2: 21 minutes between two UNSAT verdicts
    # under a 5 s z3 timeout, and a pass silent for 4 h after 'looking for
    # first diverging constraint', which the orchestrator then killed as a
    # whole.  With a ceiling each attempt runs in a forked child
    # (_run_isolated); one over the ceiling is recorded TIMEOUT and the pass
    # moves on.
    attempt_timeout: Optional[int] = None
    # The DFSan runtime disables ASLR via personality() and aborts if the call
    # is refused.  On hosts where that syscall is restricted it fails
    # intermittently, which would otherwise be recorded as a solver verdict.
    # Retry a failed attempt before believing it -- but only one that failed
    # in the process layer (_retryable); a Python exception out of the solver
    # or the mutator is deterministic for the formula and is recorded ERROR
    # at once.  Measured on libgit2 download-refs: 8 symref-parse attempts
    # each raised NotImplementedError in the string mutator and were run
    # three times apiece.
    run_retries: int = 3
    bootstrap_start: int = 4
    bootstrap_cap: int = 4096
    bootstrap_fill: str = 'ramp'
    # Byte counts to append to promising inputs when a round stalls.  Taint
    # labels attach to offsets, so bytes past EOF never appear in a predicate
    # and the solver is never asked to grow the file; extension is the only way
    # new offsets enter the search at all.
    extend_by: Tuple[int, ...] = (1, 2, 4, 8, 16, 64)
    extend_top: int = 8
    # Presumed-taint scheduling (see presume.py).  Empty tuple = off, which is
    # the historical behaviour: attempts are ordered by prefix length alone.
    presume_rules: Tuple[str, ...] = ()
    # Escalation ceiling for targets that carry an unlock score.  None = same
    # ceiling as everything else.
    presume_escalate: Optional[int] = None
    # Let scored targets outrank unscored ones outright, instead of only
    # reordering inside a rank.
    presume_first: bool = False
    # Drop prefix constraints that pin the target's own symbolic value.  A
    # switch arm is unsatisfiable when an earlier switch on the SAME value is
    # kept in the prefix: binn's GetValue switches on value->type at line 1569
    # and type_family switches on the same node at 2189, two trace records
    # apart, so "take a different arm" contradicts "keep the arm you took".
    relax_pins: bool = False
    # Forward repair depth (0 disables).  When a rerun diverges at a constraint
    # that reads only bytes the solver just set, the flipper continues from the
    # mutated input instead of pinning the divergence back (which contradicts
    # the flip: byte-at-a-time compares against a constant were unsat by
    # construction).  See flip_branch().
    forward_repair: int = 32
    presume_source: Optional[str] = None
    cov_binary: Optional[str] = None
    cov_profdata: Optional[str] = None
    llvm_cov: str = LLVM_COV
    # Site identity: 'linecol' (historical) or 'id' (per DFSan instruction).
    site_identity: str = 'linecol'
    # Keep any solver-produced input whose rerun covered a direction the corpus
    # had not, even when the flip itself failed or diverged.  Only directions
    # inside the attempt scope (include/ignore regex) count as new: a rerun
    # that is novel only in the harness or a hash backend is not a seed.
    harvest_divergent: bool = False
    # Schedule a seed's targets shallowest-first (schedule.plan_seed top_down):
    # the fewer constraints above the target, the fewer places the rerun can
    # diverge and the fewer repair runs the flip costs.
    top_down: bool = False
    # Carry the prefix pins the divergence repair discovered on earlier
    # attempts of the same seed into later attempts at deeper targets, so
    # the first solve already respects them instead of re-finding each one
    # with a rerun.  A solve that is unsat with the carried pins is retried
    # bare, so no target is lost to a pin it did not need.
    carry_pins: bool = False
    # One solve, one run per attempt: no divergence repair at all.  A rerun
    # that did not flip the target is kept when it covered anything new
    # (the harvester is always on under this flag) and the target is left
    # to whichever seed reaches it most shallowly.
    no_repair: bool = False
    # One queue over every seed in the pool, shallowest target first, with
    # inputs the attempts produce planned and queued as soon as they land
    # instead of waiting for the next round.  Implies top_down.  Rounds
    # become budget chunks of round_attempts for the reports.
    global_top_down: bool = False
    # Seeds whose parsed constraint lists stay loaded in the global loop
    # (each is the seed's whole trace; download-refs seeds run to 1 GB).
    constraints_cache: int = 2
    # Carried-site retargeting (implicit-flow carries: -dfsan-store-implicit,
    # -dfsan-arg-implicit, -dfsan-phi-implicit).  A carried site's expression
    # is ite(cond, const, other) where cond is the branch that selected the
    # constant; that branch precedes the site in the trace, so asking for the
    # other constant under the hard prefix is unsat by construction.  When such
    # a target comes back unsat, schedule a flip of the selecting branch from
    # the same seed even if its other direction is covered elsewhere, so the
    # combination is built and the carried site can be re-planned from it.
    # Also keeps an unsat memo keyed (site, direction, expression hash) so a
    # direction proven dead with one expression is not re-proved from every
    # seed that reaches it with the same expression.
    retarget_carried: bool = False
    # Byte signatures (schedule.plan_seed): also attempt a covered direction at
    # an occurrence whose condition reads input bytes over which this seed
    # never took it; at most max_signatures_per_site such attempts per target.
    byte_signatures: bool = False
    max_signatures_per_site: int = 2


def _no_assignment_outcome(solver_status: Optional[str]) -> str:
    """Outcome for a flip attempt that produced no assignment.

    'unsat' is the only status that supports the UNSAT claim.  'unknown' is
    Z3 giving up (usually its timeout): TIMEOUT, not proven.  'sat' with no
    assignment means the solver answered but the verification run or
    translation failed; None means a guard bailed before any solve.  Both are
    unresolved -- ERROR, which the certificate reports as open.
    """
    if solver_status == 'unsat':
        return OUTCOME_UNSAT
    if solver_status == 'unknown':
        return OUTCOME_TIMEOUT
    return OUTCOME_ERROR


class AttemptTimedOut(Exception):
    """One flip attempt exceeded DriverConfig.attempt_timeout."""


class AttemptCrashed(Exception):
    """The isolated attempt's process died without reporting a result."""


class ChildError(RuntimeError):
    """An exception raised inside the isolated attempt, carried as text.

    *exc_type* is the child-side exception's class name, so the parent can
    classify it (see _retryable) without unpickling an arbitrary object.
    """
    def __init__(self, exc_type: str, message: str):
        super().__init__('%s: %s' % (exc_type, message))
        self.exc_type = exc_type


# Exception classes that mean the process layer failed -- fork, exec, a
# refused syscall, a runner subprocess -- rather than the formula.  Only
# these are worth a retry; the names are matched for errors reported out of
# an isolated child.
_RETRYABLE_TYPES = (OSError, subprocess.SubprocessError)
_RETRYABLE_NAMES = frozenset(
    cls.__name__ for cls in (OSError, IOError, PermissionError, FileNotFoundError,
                             ProcessLookupError, BlockingIOError, ChildProcessError,
                             BrokenPipeError, ConnectionError, TimeoutError,
                             InterruptedError, subprocess.SubprocessError,
                             subprocess.CalledProcessError, subprocess.TimeoutExpired))


def _retryable(exc: BaseException) -> bool:
    """Whether a failed attempt may be run again.

    True for process-layer failures (the intermittent DFSan startup abort the
    retry exists for); False for anything raised by the solver, the mutator or
    the translator, which would fail the same way on every retry.
    """
    if isinstance(exc, ChildError):
        return exc.exc_type in _RETRYABLE_NAMES
    return isinstance(exc, _RETRYABLE_TYPES)



# DRIVER_PROFILE_DIR=<dir> (2026-11-20): cProfile of the global-queue run.  The parent's profile is rewritten at
# every round close (a run stopped at its time cap is SIGKILLed); each forked attempt writes its own child_<pid>.prof.
_PROFILER = None


def _profile_parent(dump: bool = False) -> None:
    global _PROFILER
    d = os.environ.get('DRIVER_PROFILE_DIR')
    if not d:
        return
    if _PROFILER is None:
        import cProfile
        os.makedirs(d, exist_ok=True)
        _PROFILER = cProfile.Profile()
        _PROFILER.enable()
    elif dump:
        _PROFILER.disable()
        _PROFILER.dump_stats(os.path.join(d, 'parent.prof'))
        _PROFILER.enable()


def _run_isolated(fn, timeout: Optional[int], logger):
    """Run *fn()* in a forked child and return its (picklable) result.

    Why a child and not a timer: the z3 timeout bounds only solver.check();
    formula construction and the divergence-repair recursion run unbounded in
    Python, and interrupting z3 from another thread (Z3_interrupt) left the
    4.8.5 context in a state that segfaulted the *next* attempt (measured on
    libgit2 objects: timeout honoured, process dead one attempt later).  A
    child holds its own copy of the context, so killing it at the deadline
    costs nothing the parent needs; a child that crashes is one failed
    attempt instead of a dead pass.  The fork is copy-on-write, and an
    attempt lives seconds, so the duplicated pages stay small.

    Raises AttemptTimedOut past *timeout* seconds (the child's process group is SIGKILLed,
    harness and parser included), AttemptCrashed when the child dies by signal or without a
    result, and ChildError (a RuntimeError) carrying the class name and text
    of an exception raised inside the child.  Falls back to running
    in-process when fork is refused.
    """
    import pickle
    import select
    import sys
    sys.stdout.flush()
    sys.stderr.flush()
    r, w = os.pipe()
    try:
        pid = os.fork()
    except OSError as exc:
        os.close(r)
        os.close(w)
        logger.warning("fork refused (%s); running the attempt in-process, unbounded", exc)
        return fn()
    if pid == 0:
        _isolated_child(fn, r, w)
    os.close(w)
    deadline = None if not timeout else _time.monotonic() + timeout
    chunks: List[bytes] = []
    try:
        while True:
            wait = None if deadline is None else max(0.0, deadline - _time.monotonic())
            ready, _, _ = select.select([r], [], [], wait)
            if not ready:
                _kill_isolated(pid)
                raise AttemptTimedOut("attempt exceeded %ds wall clock" % timeout)
            chunk = os.read(r, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(r)
    return _isolated_result(pid, chunks)


def _spawn_isolated(fn) -> Tuple[int, int]:
    """Start *fn()* in a forked child as _run_isolated does and return (pid, read fd) at once.
    The caller reads the fd to EOF and passes the chunks to _isolated_result, or kills the
    child with _kill_isolated at its deadline.  Raises OSError when fork is refused."""
    import sys
    sys.stdout.flush()
    sys.stderr.flush()
    r, w = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(r)
        os.close(w)
        raise
    if pid == 0:
        _isolated_child(fn, r, w)
    os.close(w)
    return pid, r


def _kill_isolated(pid: int) -> None:
    # The group, not just the child: a harness left running on a
    # mutated input writes its DFSan log without bound (libzahl,
    # qrencode: 200 GB each, 2026-11-16).
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)


def _isolated_child(fn, r: int, w: int) -> None:
    """The child's side of _run_isolated; never returns."""
    import pickle
    if True:
        os.close(r)
        try:
            os.setpgid(0, 0)                 # own group: the kill below takes the harness and parser with it
            import resource                  # a harness looping on a mutated input wrote 50 GB DFSan logs;
            resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 30, 8 << 30))   # whole traces stay under 2 GB
        except (OSError, ValueError):
            pass
        if _PROFILER is not None:            # the parent's profiler came along in the fork: start it from zero
            _PROFILER.clear()
        try:
            payload = pickle.dumps(('ok', fn()))
        except BaseException as exc:         # noqa: B902 -- report, never propagate
            payload = pickle.dumps(('error', (type(exc).__name__, str(exc))))
        if _PROFILER is not None:
            try:
                _PROFILER.disable()
                _PROFILER.dump_stats(os.path.join(os.environ['DRIVER_PROFILE_DIR'], 'child_%d.prof' % os.getpid()))
            except Exception:                # noqa: BLE001 -- profiling never costs an attempt
                pass
        try:
            view = memoryview(payload)
            while view:
                n = os.write(w, view)
                view = view[n:]
        finally:
            os._exit(0)


def _isolated_result(pid: int, chunks: List[bytes]):
    """Reap a child whose pipe reached EOF and return its result, or raise as _run_isolated does."""
    import pickle
    _, status = os.waitpid(pid, 0)
    try:
        # A harness whose wrapper was killed at the runner's own timeout
        # outlives the attempt (qrencode 2026-11-16: 17 of them, 400 GB).
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass
    if os.WIFSIGNALED(status):
        raise AttemptCrashed("attempt process killed by signal %d" % os.WTERMSIG(status))
    if not chunks:
        raise AttemptCrashed("attempt process exited %d without a result"
                             % os.WEXITSTATUS(status))
    kind, value = pickle.loads(b''.join(chunks))
    if kind == 'error':
        raise ChildError(*value)
    return value


def _pin_indices(constraints: Sequence[Constraint], enforced: Sequence[Constraint],
                 carried: Sequence[Constraint]) -> List[int]:
    """Trace indices of the constraints the repair pinned in a flip, the
    ones it was handed (*carried*) excluded.  The flip's constraint objects
    are the seed's own (a forked child shares the parent's), so identity
    finds them; one that is not in the trace (a reparsed forward-repair
    run's) is dropped."""
    if not enforced:
        return []
    had = {id(c) for c in carried}
    want = {id(c) for c in enforced if id(c) not in had}
    if not want:
        return []
    out = []
    for i, c in enumerate(constraints):
        if id(c) in want:
            out.append(i)
            if len(out) == len(want):
                break
    return out


class RoundReport(NamedTuple):
    number: int
    extended: int
    attempts: int
    solved: int
    unsat: int
    timeout: int
    diverged: int
    # Directions contributed by ingesting this round's inputs, kept separate
    # from directions won by flipping so seed-provided coverage is never
    # credited to the solver.
    ingest_directions: int
    flip_directions: int
    new_seeds: int
    skipped_long_prefix: int
    # Wall-clock of the round (ingest + attempts), for the §3a
    # coverage-over-time curves sampled at driver-round boundaries.
    wall_secs: float = 0.0
    # Basenames of the corpus files this round produced (flip solutions, or
    # extension variants for an extend report).  The orchestrator stages
    # exactly these into the arm pool and replays after each round, which is
    # how the curve gets the common llvm branch-direction measurement at
    # every driver-round boundary -- flip_directions is the driver's own
    # tainted-site metric and is NOT comparable across arms.
    seeds: Tuple[str, ...] = ()
    # --retarget-carried accounting: forced selecting-branch flips scheduled,
    # how many solved, and attempts skipped by the unsat memo.
    retarget_attempts: int = 0
    retarget_solved: int = 0
    memo_skipped: int = 0


class DriverResult(NamedTuple):
    coverage: SiteCoverage
    corpus_dir: str
    rounds: List[RoundReport]
    seeds_generated: int
    stop_reason: str
    run_errors: int = 0


def _stop_repair_for(ignore_site_regex: Optional[str],
                     guid_to_site: Dict[str, object]):
    """Predicate for the flipper's divergence repair: stop at ignored sites.

    *guid_to_site* is read live (the driver merges scans as seeds are
    ingested), so a guid unknown at one point may resolve later.  An unknown
    guid is repairable, as before: only a site the regex excludes stops the
    recursion.  Returns None when there is no regex, which keeps the flipper
    on its default path.
    """
    if not ignore_site_regex:
        return None
    ignore = re.compile(ignore_site_regex)

    def stop(c) -> bool:
        site = guid_to_site.get(c.guid)
        return site is not None and bool(ignore.search('%s:%d' % (site.path, site.line)))
    return stop


class _Driver:
    # Direction-level scope (DriverConfig.target_file); None = open.
    targets: Optional[Set[Tuple[int, object]]] = None
    target_contexts = None
    target_functions = None

    def __init__(self, info, runner, corpus_dir: str, cfg: DriverConfig, logger,
                 progress=None):
        self.info = info
        self.runner = runner
        self.cfg = cfg
        self.logger = logger
        self.corpus_dir = corpus_dir
        # Called with a partial DriverResult after every round.
        self.progress = progress

        # Build the mutator from a raw config so that structured mutators
        # (PNG CRC fixup and friends) never activate implicitly -- for a
        # coverage objective we want malformed inputs to stay malformed.
        raw_info = info.update(use_png_mutator=False, use_http_mutator=False,
                               use_zip_mutator=False)
        self.file_mutator: ts.FileMutator = FileMutatorRaw(raw_info)
        self.solution_translator = app_info.get_solution_translator(info)

        self.coverage = SiteCoverage()
        if cfg.target_file:
            with open(cfg.target_file) as f:
                tf = json.load(f)
            self.targets = {(int(i), d) for i, d in tf['targets']}
            # Optional path restriction, see schedule.plan_seed.
            self.target_contexts = tf.get('contexts')
            self.target_functions = tf.get('functions')
            logger.info("target file: %d (inst, direction) target(s)", len(self.targets))
        # Seeds whose trace reaches a target site without taking the target.
        self._target_seeds: Set[str] = set()
        self.targets_taken: Set[Tuple[int, object]] = set()
        self.seen_hashes: Set[bytes] = set()
        self.corpus_count = 0
        self.total_attempts = 0
        self.run_errors = 0
        self.ingested_sites: Dict[str, int] = {}
        self.seed_ext = 'bin'
        self.harvested = 0
        # Harvested inputs not yet handed to the round loop as produced seeds.
        self._harvest_pending: List[str] = []
        # --retarget-carried: (site, direction, expr hash) proven unsat, and
        # (seed, index) pairs already scheduled as forced flips.
        self.unsat_memo: Set[Tuple] = set()
        self._forced_scheduled: Set[Tuple[str, object]] = set()
        # Divergence repair stops at a site the ignore regex excludes: its
        # formula is the reason the site is ignored (sha1dc, zlib), and
        # enforcing it costs the whole attempt budget.  Measured on libgit2:
        # every 120 s TIMEOUT of the smoke runs was a repair walking into
        # src/util/hash/sha1dc/ubc_check.c.
        stop_rx = (cfg.stop_repair_regex if cfg.stop_repair_regex is not None
                   else cfg.ignore_site_regex)
        self._stop_repair = _stop_repair_for(stop_rx, self.coverage.guid_to_site)

        # Static half of presumed-taint scheduling.  Parsed once: the source
        # structure and llvm-cov's branch inventory do not change during a run.
        self._structure = None
        self._uncov_inventory: List[Tuple[int, int, str]] = []
        self._presume_file = None
        if cfg.presume_rules and cfg.presume_source:
            try:
                self._structure = presume_mod.parse_structure(cfg.presume_source)
                self._presume_file = os.path.basename(cfg.presume_source)
                if cfg.cov_binary and cfg.cov_profdata:
                    from experiments.coverage_driver import certify as certify_mod
                    for b in certify_mod.llvm_cov_branches(
                            cfg.cov_binary, cfg.cov_profdata, cfg.presume_source,
                            cfg.llvm_cov):
                        if b.true_count == 0:
                            self._uncov_inventory.append((b.line, b.col, 'T'))
                        if b.false_count == 0:
                            self._uncov_inventory.append((b.line, b.col, 'F'))
                self.logger.info(
                    "presumed-taint scheduling on (%s): %d guard(s) parsed, "
                    "%d uncovered direction(s) in llvm-cov inventory",
                    ",".join(cfg.presume_rules), len(self._structure.guards),
                    len(self._uncov_inventory))
            except Exception:
                self.logger.exception("presumed-taint setup failed; continuing without it")
                self._structure = None

    def _priority(self) -> Optional[Dict]:
        """Score uncovered targets by the presumed-tainted code they unlock.

        Recomputed each round: the observed-tainted set grows as the corpus
        grows, so a branch that was not presumable in round 1 can become so in
        round 2.
        """
        source = self.cfg.presume_source
        if self._structure is None or source is None:
            return None
        tainted_sites = []
        tainted_switches = []
        for site, kind in self.coverage.kind.items():
            if self._presume_file and not site.path.endswith(self._presume_file):
                continue
            tainted_sites.append((site.line, site.col))
            if kind == 'switch':
                tainted_switches.append(site.line)
        presumptions = presume_mod.presume(
            source, self._structure, tainted_sites,
            tainted_switches, self._uncov_inventory, rules=self.cfg.presume_rules)
        scores = presume_mod.unlock_scores(self.coverage, self._structure, presumptions)
        self.logger.info("  %s; %d uncovered target(s) carry an unlock score",
                         presume_mod.summarise(presumptions), len(scores))
        return scores or None

    # -- calcs -------------------------------------------------------------

    def calcs_for(self, seed_file: str) -> Optional[str]:
        """Resolve or produce the .calcs file for *seed_file*, cached next to it."""
        cur_info = self.runner.info.for_seed_file(seed_file)
        default_calcs = get_calcs_file_path(cur_info)
        desired = os.path.join(os.path.dirname(seed_file),
                               os.path.basename(default_calcs))
        if os.path.exists(desired):
            # A trace pass killed mid-write (libzahl: 500 MB .calcs, a 2 h
            # cap) leaves an empty or truncated file; json.load on it would
            # abort the whole run.  Check the tail and regenerate instead.
            ok = (os.path.getsize(desired) > 1
                  and json_file_complete(desired))
            if ok:
                return desired
            self.logger.warning("discarding truncated calcs %s", desired)
            os.remove(desired)
        produced = None
        for _ in range(max(1, self.cfg.run_retries)):
            produced = self.runner.calcs_pass(save_params=False, seed_file=seed_file)
            if produced:
                break
            self.run_errors += 1
        if not produced:
            self.logger.warning("calcs pass failed for %s after %d tries",
                                seed_file, self.cfg.run_retries)
            return None
        if os.path.abspath(produced) != os.path.abspath(desired):
            shutil.move(produced, desired)
        return desired

    def ingest(self, seed_file: str) -> int:
        """Run the calcs pass for a seed and fold its sites into coverage.

        Returns the count of newly covered (site, direction) pairs.
        """
        calcs = self.calcs_for(seed_file)
        if calcs is None:
            return 0
        scan = scan_calcs(calcs, self.cfg.site_identity)
        self.ingested_sites[seed_file] = len(scan.site_directions)
        if self.targets is not None:
            for site, dirs in scan.site_directions.items():
                for d in dirs:
                    if (site.inst, d) in self.targets:
                        self.targets_taken.add((site.inst, d))
                if seed_file not in self._target_seeds and any(
                        (site.inst, d) in self.targets
                        for d in all_directions(scan.site_kind.get(site, 'bool'),
                                                scan.site_cases.get(site, ())) - dirs):
                    self._target_seeds.add(seed_file)
        newly = self.coverage.merge(scan)
        self.logger.debug("Ingested %s: %d sites, %d new directions",
                          os.path.basename(seed_file), len(scan.site_directions), newly)
        return newly

    # -- corpus ------------------------------------------------------------

    def save_seed(self, seed_file: str, assignment,
                  input_file: Optional[str] = None) -> Optional[str]:
        """Materialise a solved assignment into a corpus file, or None if duplicate.

        *input_file*, when given, is the solved input itself (a forward-repair
        result, whose assignment is relative to an intermediate input) and is
        copied instead of re-applying *assignment* to *seed_file*.
        """
        path = os.path.join(self.corpus_dir, "%04d.%s" % (self.corpus_count, self.seed_ext))
        if input_file is not None:
            shutil.copyfile(input_file, path)
        else:
            self.file_mutator.mutate(seed_file, path, assignment)
        with open(path, 'rb') as f:
            digest = hashlib.md5(f.read()).digest()
        if digest in self.seen_hashes:
            os.remove(path)
            return None
        self.seen_hashes.add(digest)
        self.corpus_count += 1
        return path

    # -- the loop ----------------------------------------------------------

    def _result(self, rounds: List[RoundReport], stop_reason: str) -> DriverResult:
        return DriverResult(coverage=self.coverage, corpus_dir=self.corpus_dir,
                            rounds=list(rounds), seeds_generated=self.corpus_count,
                            stop_reason=stop_reason, run_errors=self.run_errors)

    def _report_progress(self, rounds: List[RoundReport]) -> None:
        if self.progress is None:
            return
        try:
            self.progress(self._result(rounds, 'running'))
        except Exception:
            self.logger.exception("progress hook failed")

    def run(self, seeds: List[str], reseed=None) -> DriverResult:
        """Explore from *seeds* until coverage saturates.

        *reseed*, when given, is called on saturation and may return additional
        seeds to continue with.  Bootstrap mode uses it to climb a size ladder:
        DIODE's solver minimises ``file_size_*`` (the right bias for producing
        a minimal repro), so from a tiny synthetic start every early branch is
        satisfiable by *shrinking*, and the search collapses to the empty file
        instead of growing past the target's first validation gate.  Observed
        on binn: a 4-byte start produced a 0-byte and a 1-byte input, then
        saturated with 5 sites.
        """
        for s in seeds:
            with open(s, 'rb') as f:
                self.seen_hashes.add(hashlib.md5(f.read()).digest())
        self.seed_ext = get_file_format(seeds[0]) if seeds else 'bin'
        if self.cfg.global_top_down:
            return self._run_global(seeds)

        rounds: List[RoundReport] = []
        pending = list(seeds)
        stop_reason = 'saturated'
        round_num = 0
        # Seeds the previous round did not get to (round_attempts); they go
        # after that round's new inputs so the new inputs get their turn.
        carried: List[str] = []

        while pending:
            round_num += 1
            round_start = _time.monotonic()
            if self.cfg.max_rounds is not None and round_num > self.cfg.max_rounds:
                stop_reason = 'max_rounds'
                break

            new_dirs = sum(self.ingest(s) for s in pending)
            before = self.coverage.stats()
            self.logger.info(
                "Round %d: %d seed(s) ingested, %d site(s) known, %d direction(s) missing",
                round_num, len(pending), before['sites'], before['directions_missing'])

            solved = unsat = timeout = skipped = attempts = extended = 0
            diverged = 0
            rt_attempts = rt_solved = memo_skipped = 0
            produced: List[str] = []
            priority = self._priority()
            # --unsat-defer bookkeeping, per round.
            unsat_counts: Dict[Target, int] = {}
            deferred: Dict[str, List[Attempt]] = {}
            carried_in = set(carried)
            carried = []
            round_full = False
            ordered = sorted(pending, key=lambda s: (s in carried_in, os.path.getsize(s)))

            for seed_idx, seed_file in enumerate(ordered):
                calcs = self.calcs_for(seed_file)
                if calcs is None:
                    continue
                constraints = self._load_constraints(calcs)
                if not constraints:
                    continue
                signatures = None
                if self.cfg.byte_signatures:
                    try:
                        signatures = signatures_from_calcs(calcs)
                    except Exception as exc:  # a malformed calcs: plan without
                        self.logger.warning("  byte signatures unavailable for %s: %s",
                                            os.path.basename(seed_file), exc)
                plan = plan_seed(constraints, self.coverage, seed_file,
                                 max_instances_per_site=self.cfg.max_instances_per_site,
                                 max_prefix=self.cfg.max_prefix,
                                 priority=priority,
                                 max_instances_scored=self.cfg.presume_escalate,
                                 scored_first=self.cfg.presume_first,
                                 ignore_site_regex=self.cfg.ignore_site_regex,
                                 include_site_regex=self.cfg.include_site_regex,
                                 byte_signatures=self.cfg.byte_signatures,
                                 max_signatures_per_site=self.cfg.max_signatures_per_site,
                                 signatures=signatures,
                                 top_down=self.cfg.top_down)
                skipped += plan.skipped_long_prefix
                # --carry-pins: trace indices of prefix constraints the repair
                # had to pin for this seed's earlier attempts (see _attempt).
                self._seed_pins = []
                self.logger.info("  %s: %d attempt(s) over %d site(s)",
                                 os.path.basename(seed_file), len(plan.attempts), plan.sites)

                i = 0
                while i < len(plan.attempts):
                    a = plan.attempts[i]
                    i += 1
                    if (not a.forced and a.sig is None
                            and self.coverage.is_covered(a.site, a.direction)):
                        continue   # a previous attempt in this round got it
                    if (self.cfg.unsat_defer and not a.forced
                            and unsat_counts.get(Target(a.site, a.direction), 0)
                            >= self.cfg.unsat_defer):
                        # Proven unsat from enough seeds: every other
                        # direction goes first; see DriverConfig.unsat_defer.
                        deferred.setdefault(seed_file, []).append(a)
                        continue
                    if (self.cfg.round_attempts is not None
                            and attempts >= self.cfg.round_attempts):
                        round_full = True      # before mark_attempted: retried next round
                        break
                    if not self.coverage.mark_attempted(seed_file, a.site,
                                                        a.direction, a.index):
                        continue
                    if self.cfg.retarget_carried and not a.forced:
                        key = self._memo_key(constraints[a.index], a)
                        if key in self.unsat_memo:
                            memo_skipped += 1
                            self.coverage.record_outcome(a.site, a.direction,
                                                         OUTCOME_UNSAT, seed_file)
                            continue

                    self.total_attempts += 1
                    if (self.cfg.max_attempts is not None
                            and self.total_attempts > self.cfg.max_attempts):
                        stop_reason = 'max_attempts'
                        pending = []
                        break

                    attempts += 1
                    if a.forced:
                        rt_attempts += 1
                    outcome, path = self._attempt(constraints, a, seed_file)
                    # Harvested reruns are corpus seeds for the next round too.
                    for hp in self._harvest_pending:
                        if hp not in produced:
                            produced.append(hp)
                    self._harvest_pending.clear()
                    if priority:
                        score = priority.get(Target(a.site, a.direction), 0)
                        if score:
                            self.logger.info("  unlock-scored target %s (unlock=%d) -> %s",
                                             a.short(), score, outcome)
                    if outcome == OUTCOME_SOLVED:
                        solved += 1
                        if a.forced:
                            rt_solved += 1
                        if path:
                            produced.append(path)
                        # Escalation to deeper instances of a solved target is
                        # pure waste -- the branch is covered.
                        plan = drop_escalations(plan, a.site, a.direction, a.sig)
                    elif outcome == OUTCOME_UNSAT:
                        unsat += 1
                        t = Target(a.site, a.direction)
                        unsat_counts[t] = unsat_counts.get(t, 0) + 1
                        if self.cfg.retarget_carried:
                            self.unsat_memo.add(self._memo_key(constraints[a.index], a))
                            forced = [] if a.forced else self._retarget(constraints, a, seed_file)
                            if forced:
                                plan.attempts[i:i] = forced
                    elif outcome == OUTCOME_TIMEOUT:
                        timeout += 1
                    elif outcome == OUTCOME_DIVERGED:
                        diverged += 1

                del constraints
                # DFSanExpr objects sit in reference cycles; a seed's ~1M
                # constraints otherwise wait for a rare full collection.
                gc.collect()
                if stop_reason == 'max_attempts':
                    break
                if round_full:
                    carried = ordered[seed_idx:]
                    self.logger.info("  round budget of %d attempt(s) reached at %s; "
                                     "%d seed(s) carried to the next round",
                                     self.cfg.round_attempts,
                                     os.path.basename(seed_file), len(carried))
                    break

            if deferred and stop_reason != 'max_attempts' and not round_full:
                n_def = sum(len(v) for v in deferred.values())
                dirs = {Target(a.site, a.direction)
                        for v in deferred.values() for a in v}
                self.logger.info("  %d deferred attempt(s) on %d direction(s) unsat from "
                                 "%d+ seed(s) each; trying them with the budget left",
                                 n_def, len(dirs), self.cfg.unsat_defer)
                for seed_file, atts in deferred.items():
                    calcs = self.calcs_for(seed_file)
                    if calcs is None:
                        continue
                    constraints = self._load_constraints(calcs)
                    if not constraints:
                        continue
                    for a in atts:
                        if self.coverage.is_covered(a.site, a.direction):
                            continue
                        if (self.cfg.round_attempts is not None
                                and attempts >= self.cfg.round_attempts):
                            round_full = True
                            break
                        if not self.coverage.mark_attempted(seed_file, a.site,
                                                            a.direction, a.index):
                            continue
                        self.total_attempts += 1
                        if (self.cfg.max_attempts is not None
                                and self.total_attempts > self.cfg.max_attempts):
                            stop_reason = 'max_attempts'
                            pending = []
                            break
                        attempts += 1
                        outcome, path = self._attempt(constraints, a, seed_file)
                        for hp in self._harvest_pending:
                            if hp not in produced:
                                produced.append(hp)
                        self._harvest_pending.clear()
                        if outcome == OUTCOME_SOLVED:
                            solved += 1
                            if path:
                                produced.append(path)
                        elif outcome == OUTCOME_UNSAT:
                            unsat += 1
                        elif outcome == OUTCOME_TIMEOUT:
                            timeout += 1
                        elif outcome == OUTCOME_DIVERGED:
                            diverged += 1
                    del constraints
                    gc.collect()
                    if stop_reason == 'max_attempts' or round_full:
                        break

            after = self.coverage.stats()
            gained = after['directions_covered'] - before['directions_covered']
            rounds.append(RoundReport(number=round_num, extended=extended, attempts=attempts, solved=solved,
                                      unsat=unsat, timeout=timeout, diverged=diverged,
                                      ingest_directions=new_dirs,
                                      flip_directions=gained,
                                      new_seeds=len(produced),
                                      skipped_long_prefix=skipped,
                                      wall_secs=round(_time.monotonic() - round_start, 1),
                                      seeds=tuple(os.path.basename(p)
                                                  for p in produced),
                                      retarget_attempts=rt_attempts,
                                      retarget_solved=rt_solved,
                                      memo_skipped=memo_skipped))
            self._report_progress(rounds)
            self.logger.info(
                "Round %d done: %d attempt(s) -> %d solved, %d unsat, %d timeout; "
                "%d new direction(s), %d new seed(s)",
                round_num, attempts, solved, unsat, timeout, gained, len(produced))
            if self.cfg.retarget_carried:
                self.logger.info(
                    "Round %d retargeting: %d forced selecting-branch flip(s), %d solved; "
                    "%d attempt(s) skipped by the unsat memo (%d entries)",
                    round_num, rt_attempts, rt_solved, memo_skipped, len(self.unsat_memo))

            if stop_reason != 'saturated':
                break

            if not produced and not carried and self.cfg.extend_by:
                grown = self._extend_pass()
                extended = len(grown)
                if grown:
                    self.logger.info("Round %d: no flips landed; extended %d input(s) "
                                     "to expose new offsets", round_num, len(grown))
                    rounds.append(RoundReport(number=round_num, extended=extended,
                                              attempts=attempts, solved=solved,
                                              unsat=unsat, timeout=timeout,
                                              diverged=diverged,
                                              ingest_directions=new_dirs,
                                              flip_directions=gained,
                                              new_seeds=0,
                                              skipped_long_prefix=skipped,
                                              wall_secs=round(_time.monotonic() - round_start, 1),
                                              seeds=tuple(os.path.basename(p)
                                                          for p in grown)))
                    self._report_progress(rounds)
                    pending = grown
                    continue

            if not produced and not carried:
                # No new inputs means no new paths to constrain from this
                # corpus.  In bootstrap mode that is usually the shrink
                # collapse rather than true saturation, so climb the ladder.
                extra = reseed() if reseed is not None else None
                if extra:
                    self.logger.info("Saturated at %d site(s); reseeding with %s",
                                     self.coverage.stats()['sites'],
                                     ", ".join(os.path.basename(e) for e in extra))
                    pending = extra
                    continue
                break
            pending = produced + [c for c in carried if c not in produced]

        return self._result(rounds, stop_reason)

    # -- global shortest-first loop (--global-top-down) ---------------------

    def _constraints_for(self, seed_file: str, calcs: str,
                         need: Optional[int] = None) -> List[Constraint]:
        """The seed's constraint list, from a small most-recently-used cache:
        the global queue interleaves seeds, and a reload is a JSON parse of
        the whole trace."""
        cache = getattr(self, '_cons_cache', None)
        if cache is None:
            from collections import OrderedDict
            self._cons_cache = cache = OrderedDict()
        # *need*: how many constraints the caller reads (an attempt: its target and the prefix
        # before it); None is the whole trace (planning, which also counts what the limit drops).
        hit = cache.get(seed_file)
        if hit is not None and (hit[1] is None or (need is not None and hit[1] >= need)):
            cache.move_to_end(seed_file)
            # The string models and the string mutator read the metadata of the last trace
            # loaded; without this a cached seed ran with another seed's ("Failed to find indexof").
            self._metadata_restore(hit[2])
            return hit[0]
        limit = (None if need is None or self.cfg.max_prefix is None
                 else max(need, self.cfg.max_prefix + 1))
        constraints = self._load_constraints(calcs, limit)
        cache[seed_file] = (constraints, limit, self._metadata_snapshot())
        cache.move_to_end(seed_file)
        while len(cache) > max(1, self.cfg.constraints_cache):
            cache.popitem(last=False)
            gc.collect()
        return constraints

    @staticmethod
    def _string_models() -> bool:
        return os.getenv('COMFORT_MODEL_STRLEN') == '1' or os.getenv('COMFORT_MODEL_STRSTR') == '1'

    def _metadata_snapshot(self):
        if not self._string_models():
            return None
        from util.metadata import Metadata
        u = Metadata._universe
        return ([dict(d) for d in Metadata._IndexOfMetadatas[u]],
                [dict(d) for d in Metadata._StringMetadatas[u]])

    def _metadata_restore(self, snap) -> None:
        if snap is None:
            return
        from util.metadata import Metadata
        u = Metadata._universe
        Metadata._IndexOfMetadatas[u] = [dict(d) for d in snap[0]]
        Metadata._StringMetadatas[u] = [dict(d) for d in snap[1]]

    def _plan_for(self, seed_file: str) -> Optional[Plan]:
        """Plan one seed's attempts shallowest-first; None when untraceable."""
        calcs = self.calcs_for(seed_file)
        if calcs is None:
            return None
        constraints = self._constraints_for(seed_file, calcs)
        if not constraints:
            return None
        signatures = None
        if self.cfg.byte_signatures:
            try:
                signatures = signatures_from_calcs(calcs)
            except Exception as exc:
                self.logger.warning("  byte signatures unavailable for %s: %s",
                                    os.path.basename(seed_file), exc)
        return plan_seed(constraints, self.coverage, seed_file,
                         max_instances_per_site=self.cfg.max_instances_per_site,
                         max_prefix=self.cfg.max_prefix,
                         ignore_site_regex=self.cfg.ignore_site_regex,
                         include_site_regex=self.cfg.include_site_regex,
                         byte_signatures=self.cfg.byte_signatures,
                         max_signatures_per_site=self.cfg.max_signatures_per_site,
                         signatures=signatures,
                         top_down=True,
                         targets=self.targets,
                         contexts=self.target_contexts,
                         functions=self.target_functions)

    def _run_global(self, seeds: List[str]) -> DriverResult:
        """One queue over the whole pool: the next attempt is always the
        shallowest uncovered target of any seed, and an input an attempt
        produces (a flip, or a harvested divergent rerun) is planned and
        queued at once, so a dispatch byte flipped on one attempt can have
        the branch behind it attempted on the next.  With --no-repair this
        is generational search: one solve and one run per attempt, every
        run that covers something new is a seed, nothing is ever repaired.

        Rounds are chunks of round_attempts (or everything, when unset) so
        the orchestrator's per-round curve and second-pass rule still read.
        retarget_carried and presume priorities do not apply here; the
        queue order is the whole policy.  unsat_defer does, and counts a
        fruitless divergence (no flip, nothing harvested) the same as an
        unsat: a direction that failed that way from that many seeds is
        skipped from every other seed.  The http smoke spent twelve
        attempts on one prefix-13 unsat target every seed shares, then 21
        on the prefix-14 target behind it that diverged from each seed
        without covering anything.
        """
        import heapq
        _profile_parent()
        # (sig?, prefix_len, seq, seed).  Byte-signature attempts go after
        # every real uncovered direction in the pool: their direction is
        # covered already, so they yield seeds but never directions, and at
        # a shared prefix (httpparser.c:107 at 15 in every http seed) they
        # would otherwise soak up the whole budget.
        heap: List[Tuple[int, int, int, str]] = []
        heads: Dict[str, List[Attempt]] = {}      # seed -> attempts, in key order
        counter = [0]
        skipped = [0]
        in_trace: Set[Tuple[int, object]] = set()   # targets some trace holds (target file runs)

        def key(a: Attempt) -> Tuple[int, int]:
            return (1 if a.sig is not None else 0, a.prefix_len)

        def admit(seed_file: str, ingested: bool) -> int:
            newly = 0 if ingested else self.ingest(seed_file)
            if self.targets is not None and seed_file not in self._target_seeds:
                return newly
            plan = self._plan_for(seed_file)
            if plan is None:
                return newly
            # With a target file, each target's first appearance in a trace is
            # logged whether or not it gets an attempt: a run killed at its
            # time cap writes no report, and the account must not say of a
            # target that waited in the queue, or sat beyond the prefix limit,
            # that no trace has its condition on input.
            if self.targets is not None:
                for a in sorted(list(plan.attempts) + list(plan.deep), key=key):
                    t = (a.site.inst, a.direction)
                    if a.sig is None and t not in in_trace:
                        in_trace.add(t)
                        self.logger.info("  target %s => %s in a trace at prefix %d (%s)",
                                         a.site.short(), a.direction, a.prefix_len,
                                         os.path.basename(seed_file))
            deep = plan.deep if self.cfg.deep_once else ()
            if not (plan.attempts or deep):
                return newly
            skipped[0] += plan.skipped_long_prefix
            atts = sorted(list(plan.attempts) + list(deep), key=key)
            heads[seed_file] = atts
            heapq.heappush(heap, key(atts[0]) + (counter[0], seed_file))
            counter[0] += 1
            self.logger.info("  %s: %d attempt(s) over %d site(s), shallowest at prefix %d%s",
                             os.path.basename(seed_file), len(plan.attempts),
                             plan.sites, atts[0].prefix_len,
                             ", %d target(s) only beyond the prefix limit" % len(deep)
                             if deep else "")
            return newly

        new_dirs = sum(admit(s, ingested=False) for s in seeds)
        rounds: List[RoundReport] = []
        round_num = 1
        round_start = _time.monotonic()
        before = self.coverage.stats()
        self.logger.info("Round %d (global queue): %d seed(s) ingested, %d site(s) known, "
                         "%d direction(s) missing", round_num, len(seeds),
                         before['sites'], before['directions_missing'])
        solved = unsat = timeout = diverged = attempts = 0
        produced: List[str] = []
        stop_reason = 'saturated'
        pins_seed: Optional[str] = None
        unsat_counts: Dict[Target, int] = {}
        deferred = 0
        # One byte-signature attempt per (site, direction, bytes) in the whole
        # pool: seeds sharing a prefix all offer the same one.
        sigs_tried: Set[Tuple[Site, object, frozenset]] = set()

        def close_round() -> None:
            after = self.coverage.stats()
            rounds.append(RoundReport(
                number=round_num, extended=0, attempts=attempts, solved=solved,
                unsat=unsat, timeout=timeout, diverged=diverged,
                ingest_directions=new_dirs if round_num == 1 else 0,
                flip_directions=after['directions_covered'] - before['directions_covered'],
                new_seeds=len(produced), skipped_long_prefix=skipped[0],
                wall_secs=round(_time.monotonic() - round_start, 1),
                seeds=tuple(os.path.basename(p) for p in produced)))
            self._report_progress(rounds)
            self.logger.info("Round %d done: %d attempt(s) -> %d solved, %d unsat, "
                             "%d timeout, %d diverged; %d new direction(s), %d new seed(s)",
                             round_num, attempts, solved, unsat, timeout, diverged,
                             after['directions_covered'] - before['directions_covered'],
                             len(produced))
            _profile_parent(dump=True)

        # first_pass_once: every target once without repair, then unsat_defer and repair.
        first_pass = bool(self.cfg.first_pass_once and self.cfg.unsat_defer)
        defer_limit = 1 if first_pass else self.cfg.unsat_defer
        parked: Dict[str, List[Attempt]] = {}     # seed -> attempts skipped at the limit
        inflight: Dict[Target, int] = {}          # attempts running now, per target
        unrepaired: Set[Tuple] = set()            # attempts made without repair (first pass)
        again: Set[Tuple] = set()                 # of those, the ones to make again with repair
        deep_tried, deep_dropped = [0], [0]       # attempts beyond max_prefix: made / not needed

        def pick(idle: bool):
            """The next attempt to make, as (attempt, seed, constraints); None when the queue has
            none to give now.  *idle*: nothing is running, so nothing more can arrive."""
            nonlocal deferred, parked, defer_limit, pins_seed, stop_reason, attempts, first_pass
            while heap or parked:
                if not heap:
                    if not idle:
                        return None
                    n_parked = sum(len(v) for v in parked.values())
                    if first_pass:
                        first_pass = False
                        defer_limit = max(self.cfg.unsat_defer, 2)    # room for one repaired attempt
                        self.logger.info("  first pass done: every target tried once without repair; "
                                         "%d attempt(s) back in with repair, a direction is now left "
                                         "alone after %d fruitless seed(s)", n_parked, defer_limit)
                    elif self.cfg.unsat_defer_retry:
                        defer_limit *= 2
                        self.logger.info("  queue empty: %d skipped attempt(s) back in, a direction is "
                                         "now left alone after %d fruitless seed(s)", n_parked, defer_limit)
                    else:
                        return None
                    for sf, atts in parked.items():
                        atts.sort(key=key)
                        heads[sf] = atts
                        heapq.heappush(heap, key(atts[0]) + (counter[0], sf))
                        counter[0] += 1
                    parked = {}
                    deferred -= n_parked
                _, _, _, seed_file = heapq.heappop(heap)
                atts = heads.get(seed_file)
                if not atts:
                    continue
                a = atts.pop(0)
                if atts:
                    heapq.heappush(heap, key(atts[0]) + (counter[0], seed_file))
                    counter[0] += 1
                else:
                    heads.pop(seed_file, None)
                if (not a.forced and a.sig is None
                        and self.coverage.is_covered(a.site, a.direction)):
                    continue
                t = Target(a.site, a.direction)
                # Beyond max_prefix (deep_once): one try for a target nothing has attempted,
                # never set aside for a later pass.
                deep = (a.sig is None and self.cfg.max_prefix is not None
                        and a.prefix_len > self.cfg.max_prefix)
                if deep and unsat_counts.get(t, 0) + inflight.get(t, 0) >= 1:
                    deep_dropped[0] += 1
                    continue
                # Attempts still running count: without them the parallel queue starts the same
                # target from several seeds before the first result is in.
                if (self.cfg.unsat_defer and not a.forced
                        and unsat_counts.get(t, 0) + inflight.get(t, 0) >= defer_limit):
                    deferred += 1
                    parked.setdefault(seed_file, []).append(a)
                    continue
                if a.sig is not None:
                    if (a.site, a.direction, a.sig) in sigs_tried:
                        deferred += 1
                        continue
                    sigs_tried.add((a.site, a.direction, a.sig))
                akey = (seed_file, a.site, a.direction, a.index)
                if (not self.coverage.mark_attempted(seed_file, a.site, a.direction, a.index)
                        and akey not in again):
                    continue
                again.discard(akey)
                calcs = self.calcs_for(seed_file)
                if calcs is None:
                    continue
                constraints = self._constraints_for(seed_file, calcs, need=a.index + 1)
                if not constraints or a.index >= len(constraints):
                    continue
                if seed_file != pins_seed:
                    self._seed_pins = []
                    pins_seed = seed_file
                self.total_attempts += 1
                if (self.cfg.max_attempts is not None
                        and self.total_attempts > self.cfg.max_attempts):
                    stop_reason = 'max_attempts'
                    return None
                attempts += 1
                inflight[t] = inflight.get(t, 0) + 1
                if first_pass and not deep:
                    unrepaired.add(akey)
                if deep:
                    deep_tried[0] += 1
                self.logger.info("  queue: %d seed(s) waiting, shallowest next at prefix %d",
                                 len(heads), heap[0][1] if heap else -1)
                return a, seed_file, constraints, not (first_pass or deep)
            return None

        def settle(a: Attempt, seed_file: str, outcome: str, path: Optional[str]) -> None:
            """Book one finished attempt: its inputs join the queue, its outcome the counts."""
            nonlocal solved, unsat, timeout, diverged, deferred
            t = Target(a.site, a.direction)
            akey = (seed_file, a.site, a.direction, a.index)
            if inflight.get(t, 0) > 1:
                inflight[t] -= 1
            else:
                inflight.pop(t, None)
            harvested = list(self._harvest_pending)
            self._harvest_pending.clear()
            for hp in harvested:
                if hp not in produced:
                    produced.append(hp)
                    admit(hp, ingested=True)
            if outcome == OUTCOME_SOLVED and path:
                produced.append(path)
                admit(path, ingested=True)
            # One rule for every outcome: an attempt that ends with its own target still not
            # taken was fruitless for that target.  That includes a timeout (bzip2 2026-11-19:
            # 30 minutes on one target, one 120 s timeout per seed), a "solved" whose input does
            # not show the direction, and a divergence that kept an input (a harvest of another
            # direction, or a re-seed: lodepng.cpp:4791 took 39 attempts that way, bzlib.c:1106 44).
            # (A byte-signature attempt's direction is covered already; it is fruitless unless solved.)
            fruitless = (outcome != OUTCOME_SOLVED if a.sig is not None
                         else not self.coverage.is_covered(a.site, a.direction))
            if fruitless:
                unsat_counts[t] = unsat_counts.get(t, 0) + 1
            if akey in unrepaired:
                unrepaired.discard(akey)
                if fruitless and outcome == OUTCOME_DIVERGED and not self.cfg.no_repair:
                    # Its one run left the path: the attempt is made again with repair
                    # once every target has had its first try.
                    again.add(akey)
                    parked.setdefault(seed_file, []).append(a)
                    deferred += 1
            if outcome == OUTCOME_SOLVED:
                solved += 1
                rest = heads.get(seed_file)
                if rest:
                    heads[seed_file] = [x for x in rest
                                        if not (x.site == a.site and x.direction == a.direction
                                                and x.sig == a.sig)]
            elif outcome == OUTCOME_UNSAT:
                unsat += 1
            elif outcome == OUTCOME_TIMEOUT:
                timeout += 1
            elif outcome == OUTCOME_DIVERGED:
                diverged += 1

        def next_round() -> bool:
            """Close the round whose attempts are used up; False when that was the last one."""
            nonlocal round_num, round_start, before, solved, unsat, timeout, diverged, attempts, produced, stop_reason
            close_round()
            round_num += 1
            if self.cfg.max_rounds is not None and round_num > self.cfg.max_rounds:
                stop_reason = 'max_rounds'
                attempts = 0
                return False
            round_start = _time.monotonic()
            before = self.coverage.stats()
            solved = unsat = timeout = diverged = attempts = 0
            produced = []
            return True

        def round_full() -> bool:
            return self.cfg.round_attempts is not None and attempts >= self.cfg.round_attempts

        # Parallel attempts need the forked child (attempt_timeout); carried pins are per seed and
        # in order, which attempts running side by side would not respect.
        jobs = (self.cfg.attempt_jobs
                if self.cfg.attempt_timeout and not self.cfg.carry_pins else 1)
        if jobs <= 1:
            while True:
                nxt = pick(True)
                if nxt is None:
                    break
                a, seed_file, constraints, repair = nxt
                outcome, path = self._attempt(constraints, a, seed_file, repair=repair)
                settle(a, seed_file, outcome, path)
                if round_full() and not next_round():
                    break
        else:
            # Up to *jobs* attempts wait on their forked children at once.  Everything that
            # touches the driver's state (choosing the next attempt, taking in a child's inputs,
            # the counts) still happens here, one attempt at a time; only the children overlap.
            # Attempts still running count toward a target's limit (inflight in pick).
            import select
            self.logger.info("  attempts run %d at a time", jobs)
            running: Dict[int, list] = {}         # read fd -> [pid, generator, attempt, seed, chunks, deadline]
            launched = 0

            def advance(gen, a, seed_file, value=None, exc=None) -> None:
                while True:
                    try:
                        fn = gen.throw(exc) if exc is not None else gen.send(value)
                    except StopIteration as done:
                        settle(a, seed_file, *done.value)
                        return
                    value = exc = None
                    try:
                        pid, r = _spawn_isolated(fn)
                    except OSError as e:
                        self.logger.warning("fork refused (%s); running the attempt in-process, unbounded", e)
                        try:
                            value = fn()
                        except BaseException as e2:      # noqa: B902
                            exc = e2
                        continue
                    running[r] = [pid, gen, a, seed_file, [], _time.monotonic() + self.cfg.attempt_timeout]
                    return

            while True:
                while len(running) < jobs and not round_full() and stop_reason != 'max_attempts':
                    nxt = pick(not running)
                    if nxt is None:
                        break
                    a, seed_file, constraints, repair = nxt
                    launched += 1
                    advance(self._attempt_gen(constraints, a, seed_file, block=1000000 + 1000 * launched,
                                              repair=repair),
                            a, seed_file)
                if not running:
                    try:
                        self._sweep_logs()
                    except Exception:            # noqa: BLE001
                        pass
                    if round_full() and stop_reason != 'max_attempts' and next_round():
                        continue
                    break                        # pick(idle) had nothing: the queue is done
                wait = max(0.0, min(e[5] for e in running.values()) - _time.monotonic())
                ready, _, _ = select.select(list(running), [], [], wait)
                for r in ready:
                    e = running[r]
                    chunk = os.read(r, 1 << 20)
                    if chunk:
                        e[4].append(chunk)
                        continue
                    del running[r]
                    os.close(r)
                    try:
                        value = _isolated_result(e[0], e[4])
                    except BaseException as ex:          # noqa: B902 -- the attempt sorts it
                        advance(e[1], e[2], e[3], exc=ex)
                    else:
                        advance(e[1], e[2], e[3], value=value)
                now = _time.monotonic()
                for r, e in list(running.items()):
                    if e[5] <= now and r in running:
                        del running[r]
                        os.close(r)
                        _kill_isolated(e[0])
                        advance(e[1], e[2], e[3],
                                exc=AttemptTimedOut("attempt exceeded %ds wall clock" % self.cfg.attempt_timeout))

        if attempts or not rounds:
            close_round()
        if deep_tried[0] or deep_dropped[0]:
            self.logger.info("  beyond the prefix limit: %d target(s) tried once, %d occurrence(s) "
                             "left alone (their target had an attempt already)",
                             deep_tried[0], deep_dropped[0])
        if deferred:
            self.logger.info("  %d attempt(s) skipped: direction unsat or fruitlessly "
                             "diverged from %d+ seed(s), or a byte signature already "
                             "tried from another seed", deferred, self.cfg.unsat_defer)
        self._cons_cache = None
        gc.collect()
        return self._result(rounds, stop_reason)

    def _extend_pass(self) -> List[str]:
        """Append bytes to the inputs that got deepest, and keep what adds coverage.

        Extends the corpus files carrying the most tainted sites, on the theory
        that they are the ones whose prefix cleared the most validation.  A
        variant is kept only if ingesting it covers something new -- otherwise
        the corpus fills with near-duplicates.
        """
        ranked = sorted(self.ingested_sites.items(), key=lambda kv: -kv[1])
        kept: List[str] = []
        for seed_file, _n in ranked[:self.cfg.extend_top]:
            if not os.path.exists(seed_file):
                continue
            for extra in self.cfg.extend_by:
                path = os.path.join(self.corpus_dir, "ext_%04d.%s"
                                    % (self.corpus_count, self.seed_ext))
                bootstrap_mod.extend(seed_file, path, extra, self.cfg.bootstrap_fill)
                with open(path, 'rb') as f:
                    digest = hashlib.md5(f.read()).digest()
                if digest in self.seen_hashes:
                    os.remove(path)
                    continue
                self.seen_hashes.add(digest)
                self.corpus_count += 1
                if self.ingest(path) > 0:
                    kept.append(path)
        return kept

    # -- carried-site retargeting ------------------------------------------

    @staticmethod
    def _memo_key(c: Constraint, a: Attempt) -> Tuple:
        try:
            h = hash(c.expr)
        except Exception:
            h = id(c)
        return (a.site, a.direction, h)

    @staticmethod
    def _ite_condition_ids(expr) -> Set[int]:
        """AST ids of every ite condition in *expr* and of the boolean
        connective tree under each condition (and/or/not), down to the
        comparisons.  The selecting branch's own expression, or its negation,
        is one of those nodes."""
        import z3
        ids: Set[int] = set()
        seen: Set[int] = set()
        stack = [expr]
        while stack:
            e = stack.pop()
            try:
                eid = e.get_id()
            except Exception:
                continue
            if eid in seen:
                continue
            seen.add(eid)
            if not z3.is_app(e):
                continue
            # A carry is ite(cond, carried_const, other): the parser writes
            # the selected constant as the then-arm.  The parser's own memory
            # and bounds models also use ite, with arithmetic in both arms;
            # those are not carries and their conditions are not forced.
            if z3.is_app_of(e, z3.Z3_OP_ITE) and z3.is_bv_value(e.arg(1)):
                cstack = [e.arg(0)]
                while cstack:
                    c = cstack.pop()
                    cid = c.get_id()
                    if cid in ids:
                        continue
                    ids.add(cid)
                    if z3.is_and(c) or z3.is_or(c) or z3.is_not(c):
                        cstack.extend(c.arg(k) for k in range(c.num_args()))
            stack.extend(e.arg(k) for k in range(e.num_args()))
            if len(seen) > 20000:
                break
        return ids

    def _retarget(self, constraints: Sequence[Constraint], a: Attempt,
                  seed_file: str) -> List[Attempt]:
        """Forced flips of the branches that selected a carried site's value.

        Returns Attempts (forced=True) for every prefix constraint whose
        expression is an ite condition of the unsat target's expression.  Empty
        when the target carries nothing (no ite) or the selecting branch is not
        in this seed's trace.
        """
        target = constraints[a.index]
        expr = getattr(getattr(target, 'expr', None), 'expression', None)
        if expr is None:
            return []
        try:
            cond_ids = self._ite_condition_ids(expr)
        except Exception:
            return []
        if not cond_ids:
            return []
        out: List[Attempt] = []
        sites_done: Set = set()
        for j in range(a.index - 1, -1, -1):
            c = constraints[j]
            ce = getattr(getattr(c, 'expr', None), 'expression', None)
            if ce is None:
                continue
            try:
                if ce.get_id() not in cond_ids:
                    continue
            except Exception:
                continue
            site = self.coverage.guid_to_site.get(c.guid)
            if site is None or site in sites_done:
                continue
            # Nearest preceding occurrence only: in a loop that is the one
            # that selected the value; one forced flip per (seed, site).
            sites_done.add(site)
            if (seed_file, site) in self._forced_scheduled:
                continue
            from util.dfsan import SwitchConstraint
            if isinstance(c, SwitchConstraint):
                self.logger.info("  retarget %s: selecting switch at %s (index %d) -- "
                                 "switch flips are not forced", a.short(), site.short(), j)
                continue
            direction = not c.runtime_boolean_value()
            self._forced_scheduled.add((seed_file, site))
            out.append(Attempt(index=j, site=site, direction=direction, rank=0,
                               occurrences=1, prefix_len=j, forced=True))
            self.logger.info("  retarget %s: forcing selecting branch %s => %s (index %d)",
                             a.short(), site.short(), direction, j)
        return out

    def _load_constraints(self, calcs: str, limit: Optional[int] = None) -> List[Constraint]:
        # String models need this seed's metadata, not the first seed's.
        if self._string_models():
            from util.metadata import Metadata
            Metadata.reset_universe()
        poi = get_ordered_constraints(calcs, constraint_limit=limit)
        return [p for p in poi if isinstance(p, Constraint)]

    def _relax_pins(self, target: Constraint, prefix: Sequence[Constraint],
                    a: Attempt) -> List[Constraint]:
        """Remove prefix constraints over the target's own symbolic value.

        Keeping them makes the solve unsat by construction whenever the same
        value was already tested upstream -- the solver is asked to change a
        value and preserve every earlier test of it at once.  Dropping them
        lets the earlier branch follow the new value instead; the re-run still
        has to reach the target, so a bad relaxation shows up as a divergence,
        not as a false coverage claim.
        """
        try:
            key = hash(getattr(target, 'expr'))
        except Exception:
            return list(prefix)
        kept = [c for c in prefix
                if not (hasattr(c, 'expr') and hash(c.expr) == key)]
        dropped = len(prefix) - len(kept)
        if dropped:
            self.logger.info("  relaxed %d prefix constraint(s) pinning the target's "
                             "own value: %s", dropped, a.short())
        return kept

    def _carried_pins(self, constraints: Sequence[Constraint], target: Constraint,
                      index: int) -> List[Constraint]:
        """Prefix pins learned on this seed that sit above *index*, minus any
        over the target's own value (those are exactly the pins _relax_pins
        drops: keeping an earlier test of the value being changed is unsat
        by construction)."""
        pins = getattr(self, '_seed_pins', None) or []
        try:
            key = hash(getattr(target, 'expr'))
        except Exception:
            key = None
        out = []
        for k in pins:
            if k >= index:
                continue
            c = constraints[k]
            if key is not None and hasattr(c, 'expr') and hash(c.expr) == key:
                continue
            out.append(c)
        return out

    def _learn_pins(self, indices: Sequence[int]) -> None:
        pins = getattr(self, '_seed_pins', None)
        if pins is None:
            self._seed_pins = pins = []
        new = [k for k in indices if k not in pins]
        if new:
            pins.extend(sorted(new))
            self.logger.info("  learned %d prefix pin(s) for this seed (%d total)",
                             len(new), len(pins))

    def _harvester(self, seed_file: str):
        """on_run hook: a rerun that reached new coverage is a seed, flipped or not.

        The flipper judges a rerun by whether it stayed on the seed's path;
        for a coverage objective a run that left the path is new territory.
        """
        ignore = (re.compile(self.cfg.ignore_site_regex)
                  if self.cfg.ignore_site_regex else None)
        include = (re.compile(self.cfg.include_site_regex)
                   if self.cfg.include_site_regex else None)

        def in_scope(site) -> bool:
            if ignore is not None and ignore.search('%s:%d' % (site.path, site.line)):
                return False
            return include is None or bool(include.search(site.path))

        def on_run(assignment, directions) -> None:
            per_guid = (directions.all.items() if hasattr(directions, 'all')
                        else ((g, [d]) for g, d in directions.items()))
            fresh = None
            for guid, dirs in per_guid:
                if self.targets is not None:
                    # Target scope: a rerun is a seed exactly when it takes a
                    # target nothing took before, known site or not (a target
                    # behind a guard has no site until something reaches it).
                    try:
                        inst = int(guid)
                    except (TypeError, ValueError):
                        continue
                    hit = [d for d in dirs if (inst, d) in self.targets
                           and (inst, d) not in self.targets_taken]
                    if hit:
                        fresh = (self.coverage.guid_to_site.get(guid, guid), hit[0])
                        break
                    continue
                site = self.coverage.guid_to_site.get(guid)
                if site is None:
                    # A site no merged scan knows: new only when the scope
                    # is open, since it cannot be placed inside it.
                    if include is None and ignore is None:
                        fresh = (guid, None)
                        break
                    continue
                if not in_scope(site):
                    continue
                have = self.coverage.covered.get(site, set())
                for d in dirs:
                    if d not in have:
                        fresh = (site, d)
                        break
                if fresh:
                    break
            if fresh is None:
                return
            path = self.save_seed(seed_file, assignment)
            if path is None:
                return
            newly = self.ingest(path)
            self.harvested += 1
            self._harvest_pending.append(path)
            self.logger.info("  harvested %s: %d new direction(s) (first: %s)",
                             os.path.basename(path), newly,
                             fresh[0].short() if hasattr(fresh[0], 'short') else fresh[0])
        return on_run

    def _attempt(self, constraints: Sequence[Constraint], a: Attempt,
                 seed_file: str, repair: bool = True) -> Tuple[str, Optional[str]]:
        """One attempt, start to finish: _attempt_gen with its flips run one at a time."""
        gen = self._attempt_gen(constraints, a, seed_file, repair=repair)
        value = exc = None
        while True:
            try:
                fn = gen.throw(exc) if exc is not None else gen.send(value)
            except StopIteration as done:
                return done.value
            value = exc = None
            try:
                value = _run_isolated(fn, self.cfg.attempt_timeout, self.logger)
            except BaseException as e:       # noqa: B902 -- handed to the attempt, which sorts it
                exc = e

    def _attempt_gen(self, constraints: Sequence[Constraint], a: Attempt,
                     seed_file: str, block: Optional[int] = None, repair: bool = True):
        """An attempt as a generator: it yields each flip that is to run in a forked child and
        is sent that child's result (or thrown its failure); its return value is (outcome, path).
        _attempt runs the flips one at a time; the parallel queue (attempt_jobs) keeps several
        attempts waiting on their children at once and resumes each when its child ends.
        *block*, in the parallel queue, is where this attempt's child numbers the inputs it saves."""
        # 2026-11-09: every temp file of one attempt (the flipper's mkstemp MUTATEDFILE inputs and the .calcs the
        # trace writes next to them) lives in a directory of its own, removed when the attempt ends however it ends.
        # Before this, a calcs pass that timed out or an attempt SIGKILLed at attempt_timeout left its partial
        # .calcs in /tmp: 3225 files, 89 GB, filled the disk during the v2m runs. DONT_REMOVE_FILES keeps them.
        import tempfile
        adir = tempfile.mkdtemp(prefix='attempt_')
        try:
            return (yield from self._attempt_inner(constraints, a, seed_file, adir, block, repair))
        finally:
            if not os.getenv('DONT_REMOVE_FILES'):
                # 2026-11-16: an attempt killed at its timeout also leaves the DFSan log of its mutated input in
                # the analysis folder (qrencode: 244 logs, 383 GB in 85 minutes). With one attempt at a time every
                # MUTATEDFILE log there is this attempt's; in the parallel queue only those named after the
                # mutated inputs still in its directory are (the rest go when the queue is idle, _sweep_logs).
                try:
                    if block is None:
                        self._sweep_logs()
                    else:
                        self._sweep_logs([f for f in os.listdir(adir) if 'MUTATEDFILE' in f and not f.endswith('.calcs')])
                except Exception:        # noqa: BLE001 -- cleanup must never fail an attempt
                    self.logger.debug("could not sweep attempt logs", exc_info=True)
                shutil.rmtree(adir, ignore_errors=True)

    def _sweep_logs(self, names: Optional[List[str]] = None) -> None:
        """Remove the DFSan logs of mutated inputs from the analysis folder: all, or those of *names*."""
        import glob
        folder = self.runner.info.get_local_analysis_folder()
        pats = ['*MUTATEDFILE*.dfsan_log_*.pb'] if names is None else [glob.escape(n) + '*.dfsan_log_*.pb' for n in names]
        for pat in pats:
            for f in glob.glob(os.path.join(folder, pat)):
                try:
                    os.remove(f)
                except OSError:
                    pass

    def _attempt_inner(self, constraints: Sequence[Constraint], a: Attempt,
                       seed_file: str, adir: Optional[str] = None, block: Optional[int] = None,
                       repair: bool = True):
        no_repair = self.cfg.no_repair or not repair
        target = constraints[a.index]
        prefix = constraints[:a.index]
        if self.cfg.relax_pins:
            prefix = self._relax_pins(target, prefix, a)
        # Logged before the solve so a hung or killed pass names its site.
        self.logger.info("  attempt %d: %s (%s)%s", self.total_attempts, a.short(),
                         os.path.basename(seed_file), "" if repair else " no repair")
        t0 = _time.monotonic()

        result = None
        last_exc: Optional[BaseException] = None
        on_run = (self._harvester(seed_file)
                  if self.cfg.harvest_divergent or no_repair else None)
        carried = (self._carried_pins(constraints, target, a.index)
                   if self.cfg.carry_pins and not no_repair else [])
        if carried:
            self.logger.info("  carrying %d pin(s) from earlier attempts on this seed",
                             len(carried))

        # The attempt keeps its seed's string metadata: a flip run again after a process-level
        # failure forks when the driver has since loaded other seeds' traces.
        meta = self._metadata_snapshot()

        def flip(initial=None):
            return experiment_flip_branch(
                target, seed_file, prefix, self.info, self.file_mutator,
                self.solution_translator, self.runner, self.cfg.run_timeout,
                on_run=on_run, solver_timeout=self.cfg.solver_timeout,
                target_direction=a.direction,
                stop_repair_at=self._stop_repair,
                forward_repair_depth=0 if no_repair else self.cfg.forward_repair,
                initial_constraints=initial,
                repair=not no_repair)

        def flip_with_pins():
            r = flip(carried)
            if carried and r.assignment is None and r.solver_status == 'unsat':
                # A carried pin the target did not need made it unsat;
                # the bare solve is what the flip would have been without
                # --carry-pins, so the outcome can never be worse.
                self.logger.info("  unsat with carried pins, retrying bare")
                r = flip(None)
            return r

        def flip_in_child():
            # Only what the parent needs crosses the pipe: the verdict, and
            # whatever the harvester saved so the parent can adopt it.
            import tempfile
            self._metadata_restore(meta)
            if block is not None:         # parallel queue: children save inputs at once, each numbers its own from here
                self.corpus_count = block
            saved = (tempfile.tempdir, os.environ.get('TMPDIR'))
            if adir:                      # the forked child's temp files go to the attempt's directory
                tempfile.tempdir = adir; os.environ['TMPDIR'] = adir
            before_hashes = set(self.seen_hashes)
            before_pending = len(self._harvest_pending)
            try:
                r = flip_with_pins()
            finally:                      # matters only for the in-process fallback when fork is refused
                tempfile.tempdir = saved[0]
                if saved[1] is None: os.environ.pop('TMPDIR', None)
                else: os.environ['TMPDIR'] = saved[1]
            inp = r.input_file
            if (block is not None and inp is None and r.assignment is not None
                    and (r.flipped_branch or getattr(r, 'stale_divergence', False))):
                # Parallel queue: write the input here.  The string mutator reads the metadata of
                # the last trace loaded, and by the time the driver books this attempt it has loaded
                # other seeds' (hiredis 2026-11-20: "Failed to find indexof"); in this child it is
                # still what it was when the attempt started.
                try:
                    inp = os.path.join(adir, 'result.' + self.seed_ext)
                    self.file_mutator.mutate(seed_file, inp, r.assignment)
                except Exception as exc:      # noqa: BLE001 -- best effort, as in the driver
                    self.logger.info("  could not materialise the input: %s", str(exc)[:120])
                    inp = None
            return (r.flipped_branch, r.assignment, r.solver_status,
                    list(self._harvest_pending[before_pending:]),
                    self.corpus_count,
                    [h for h in self.seen_hashes if h not in before_hashes],
                    inp, getattr(r, 'stale_divergence', False),
                    _pin_indices(constraints, r.constraints, carried)
                    if self.cfg.carry_pins else [],
                    getattr(r, 'shadowed_by', None))

        for tries in range(max(1, self.cfg.run_retries)):
            try:
                if self.cfg.attempt_timeout:
                    (flipped, assignment, status, harvested, count,
                     new_hashes, input_file, stale, learned, shadow) = (yield flip_in_child)
                    if block is None:
                        self.corpus_count = max(self.corpus_count, count)
                    else:                 # two children running at once may have saved the same bytes
                        for hp in list(harvested):
                            if os.path.exists(hp):
                                with open(hp, 'rb') as f:
                                    digest = hashlib.md5(f.read()).digest()
                                if digest in self.seen_hashes:
                                    os.remove(hp)
                                    harvested.remove(hp)
                    self.seen_hashes.update(new_hashes)
                    self._learn_pins(learned)
                    for hp in harvested:
                        if os.path.exists(hp):
                            self.ingest(hp)       # calcs cached by the child
                            self.harvested += 1
                            self._harvest_pending.append(hp)
                    from experiments.branch_flipper.flipper_util.config import BranchFlipResult
                    result = BranchFlipResult(flipped, assignment, [], None,
                                              solver_status=status,
                                              input_file=input_file,
                                              stale_divergence=stale,
                                              shadowed_by=shadow)
                else:
                    result = flip_with_pins()
                    if self.cfg.carry_pins:
                        self._learn_pins(_pin_indices(constraints, result.constraints,
                                                      carried))
                break
            except RunTimedOut:
                # A genuine target property, not flakiness -- do not retry.
                self.coverage.record_outcome(a.site, a.direction, OUTCOME_TIMEOUT, seed_file)
                return OUTCOME_TIMEOUT, None
            except AttemptTimedOut:
                self.logger.warning("  attempt exceeded %ds wall clock after %.0fs, "
                                    "recorded TIMEOUT: %s", self.cfg.attempt_timeout,
                                    _time.monotonic() - t0, a.short())
                self.coverage.record_outcome(a.site, a.direction, OUTCOME_TIMEOUT, seed_file)
                return OUTCOME_TIMEOUT, None
            except AttemptCrashed as exc:
                # Deterministic for a given formula; retrying would only
                # crash again.  Open in the certificate, not a verdict.
                self.logger.warning("  attempt crashed (%s), recorded ERROR: %s",
                                    exc, a.short())
                self.run_errors += 1
                self.coverage.record_outcome(a.site, a.direction, OUTCOME_ERROR, seed_file)
                return OUTCOME_ERROR, None
            except Exception as exc:
                if str(exc).startswith('RunTimedOut:'):
                    # Raised inside the child; same meaning as the direct case.
                    self.coverage.record_outcome(a.site, a.direction, OUTCOME_TIMEOUT,
                                                 seed_file)
                    return OUTCOME_TIMEOUT, None
                last_exc = exc
                self.run_errors += 1
                if not _retryable(exc):
                    # Solver, mutator or translator failure: deterministic for
                    # this formula, so a retry only repeats it.
                    self.logger.warning("  attempt errored, recorded ERROR: %s -- %s",
                                        a.short(), exc,
                                        exc_info=not self.cfg.attempt_timeout)
                    self.coverage.record_outcome(a.site, a.direction, OUTCOME_ERROR,
                                                 seed_file)
                    return OUTCOME_ERROR, None
                self.logger.debug("  attempt errored (try %d/%d): %s -- %s",
                                  tries + 1, self.cfg.run_retries, a.short(), exc,
                                  exc_info=not self.cfg.attempt_timeout)

        self.logger.debug("  attempt took %.1fs", _time.monotonic() - t0)
        if result is None:
            self.logger.warning("  attempt failed after %d tries: %s (%s)",
                                self.cfg.run_retries, a.short(), last_exc)
            self.coverage.record_outcome(a.site, a.direction, OUTCOME_ERROR, seed_file)
            return OUTCOME_ERROR, None

        if result.assignment is None:
            # No assignment.  Route on what Z3 actually answered: only a real
            # 'unsat' may be recorded as one -- a solver timeout ('unknown'),
            # or a sat solve whose verification run failed, is unresolved, and
            # recording it as unsat would let the certificate (and now the
            # persisted outcomes file) call live code proven dead.
            outcome = _no_assignment_outcome(result.solver_status)
            shadow = getattr(result, 'shadowed_by', None)
            if shadow:
                self.logger.info("  unsat shadowed by %s: %s",
                                 ', '.join(p['ppt'] for p in shadow), a.short())
            self.coverage.record_outcome(a.site, a.direction, outcome, seed_file,
                                         shadowed_by=shadow)
            return outcome, None

        if not result.flipped_branch:
            # The solver answered, but running its assignment took a different
            # path and never reached the branch.  Measured on binn: 41 of 400
            # attempts in a 400-attempt run.  Folding these into UNSAT would let
            # the certificate call a branch "provably dead along this prefix" on
            # the strength of a path that was never actually followed.  (The
            # flipper's own "target branch not flipped" log line fires far more
            # often -- 373 times in the same run -- but most of those end with
            # no assignment at all after its divergence-repair pass, and land in
            # UNSAT, which is why that bucket stays as coarse as it is.)
            self.coverage.record_outcome(a.site, a.direction, OUTCOME_DIVERGED, seed_file)
            if getattr(result, 'stale_divergence', False):
                # The assignment reshaped the input so the seed trace's
                # occurrences no longer line up (see BranchFlipResult).  Seed
                # the next round from it: its own trace is aligned, and the
                # target is attempted again from there.
                try:
                    if block is None:
                        path = self.save_seed(seed_file, result.assignment)
                    else:                     # the child wrote it, or could not
                        path = (self.save_seed(seed_file, result.assignment, result.input_file)
                                if result.input_file and os.path.exists(result.input_file) else None)
                except Exception as exc:
                    # The string mutator resolves index-of variables against
                    # the metadata of the last parsed trace, which after the
                    # repair reruns is not the seed's; an assignment naming
                    # one of them cannot be re-applied here.  Best effort.
                    self.logger.info("  could not materialise the reshaped input: %s",
                                     str(exc)[:120])
                    path = None
                if path is not None:
                    self.ingest(path)
                    self.harvested += 1
                    self._harvest_pending.append(path)
                    self.logger.info("  re-seeded from the reshaped input %s",
                                     os.path.basename(path))
            return OUTCOME_DIVERGED, None

        if block is not None and not (result.input_file and os.path.exists(result.input_file)):
            path = None                       # parallel queue: only the child can write it (see flip_in_child)
        else:
            path = self.save_seed(seed_file, result.assignment, result.input_file)
        if result.input_file and os.path.exists(result.input_file):
            os.remove(result.input_file)
        if path is not None:
            self.ingest(path)
        else:
            # Duplicate content: the flip "succeeded" but produced nothing new.
            self.coverage.record_outcome(a.site, a.direction, OUTCOME_SOLVED, seed_file)
        return OUTCOME_SOLVED, path


def explore(info, runner, seeds: List[str], corpus_dir: str,
            cfg: DriverConfig, logger=None, progress=None) -> DriverResult:
    """Run the coverage-driven loop.  If *seeds* is empty, bootstrap one.

    *progress*, when given, receives a partial DriverResult (stop_reason
    'running') after every round, so a caller killed mid-run keeps the stats.
    """
    logger = logger or ac2_logging.logger("coverage driver")
    os.makedirs(corpus_dir, exist_ok=True)
    drv = _Driver(info, runner, corpus_dir, cfg, logger, progress=progress)

    if not seeds:
        logger.info("No seed corpus given -- bootstrapping from a synthetic input.")

        def probe(path: str) -> int:
            calcs = drv.calcs_for(path)
            if calcs is None:
                return 0
            return len(scan_calcs(calcs, cfg.site_identity).guid_to_site)

        first = bootstrap_mod.bootstrap(
            corpus_dir, drv.seed_ext, probe,
            start=cfg.bootstrap_start, cap=cfg.bootstrap_cap,
            fill=cfg.bootstrap_fill, logger=logger)
        if first is None:
            logger.error("Bootstrap failed: no synthetic input up to %d bytes produced "
                         "any tainted constraint. The target may not read the input file, "
                         "or the harness may reject it before any tainted branch runs.",
                         cfg.bootstrap_cap)
            return DriverResult(coverage=drv.coverage, corpus_dir=corpus_dir, rounds=[],
                                seeds_generated=0, stop_reason='bootstrap_failed')

        # Sizes still to try, largest last.  Each is injected only when the
        # search saturates at the current size.
        ladder = [n for n in bootstrap_mod.size_ladder(cfg.bootstrap_start,
                                                       cfg.bootstrap_cap)
                  if n > os.path.getsize(first)]

        def reseed():
            while ladder:
                size = ladder.pop(0)
                path = os.path.join(corpus_dir, "grow_%05d.%s" % (size, drv.seed_ext))
                bootstrap_mod.make_input(path, size, cfg.bootstrap_fill)
                if drv.ingest(path) or drv.calcs_for(path):
                    return [path]
            return None

        return drv.run([first], reseed=reseed)

    return drv.run(seeds)
