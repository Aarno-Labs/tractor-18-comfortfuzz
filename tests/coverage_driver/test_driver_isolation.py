"""_run_isolated: the per-attempt wall-clock ceiling of the coverage driver."""
import logging
import os
import time

import pytest

from experiments.coverage_driver import afl_arm
from experiments.coverage_driver.driver import (
    AttemptCrashed, AttemptTimedOut, _run_isolated,
)

LOG = logging.getLogger('test')


def test_result_crosses_the_pipe():
    big = {'**value_%d' % i: i for i in range(50000)}
    assert _run_isolated(lambda: (True, big, 'sat'), 30, LOG) == (True, big, 'sat')


def test_no_timeout_means_unbounded():
    assert _run_isolated(lambda: 7, None, LOG) == 7


def test_timeout_kills_the_child():
    def hang():
        while True:
            time.sleep(1)
    t0 = time.monotonic()
    with pytest.raises(AttemptTimedOut):
        _run_isolated(hang, 1, LOG)
    assert time.monotonic() - t0 < 5


def test_child_exception_is_reported_not_raised_raw():
    def boom():
        raise ValueError("bad formula")
    with pytest.raises(RuntimeError, match="ValueError: bad formula"):
        _run_isolated(boom, 10, LOG)


def test_child_crash_is_a_crash():
    def die():
        os.kill(os.getpid(), 11)
    with pytest.raises(AttemptCrashed):
        _run_isolated(die, 10, LOG)


def test_parent_state_is_untouched():
    state = {'n': 0}

    def mutate():
        state['n'] = 99
        return state['n']
    assert _run_isolated(mutate, 10, LOG) == 99
    assert state['n'] == 0


def test_scoped_totals_counts_only_matching_files():
    export = {'data': [{'files': [
        {'filename': '/b/src/libgit2/transports/smart.c',
         'summary': {'branches': {'count': 10, 'covered': 4}}},
        {'filename': '/b/src/libgit2/indexer.c',
         'summary': {'branches': {'count': 6, 'covered': 3}}},
        {'filename': '/b/src/util/str.c',
         'summary': {'branches': {'count': 100, 'covered': 50}}},
    ]}]}
    s = afl_arm.scoped_totals(export, r'/src/libgit2/(transports/|indexer\.c$)')
    assert (s['files'], s['branch_count'], s['branch_covered']) == (2, 16, 7)
    assert abs(s['branch_percent'] - 43.75) < 1e-9


# ---------------------------------------------------------------------------
# Retry rule: only process-layer failures are run again (P-10)
# ---------------------------------------------------------------------------

from experiments.coverage_driver.driver import (  # noqa: E402
    ChildError, _retryable, _stop_repair_for,
)


def test_child_error_carries_the_type_name():
    def boom():
        raise NotImplementedError("bytes after the end of the string")
    with pytest.raises(ChildError) as info:
        _run_isolated(boom, 10, LOG)
    assert info.value.exc_type == 'NotImplementedError'
    assert isinstance(info.value, RuntimeError)      # the old contract still holds


def test_mutator_and_solver_errors_are_not_retried():
    for exc in (ChildError('NotImplementedError', 'x'), ChildError('OverflowError', 'x'),
                ChildError('MemoryError', ''), ChildError('ValueError', 'x'),
                ChildError('AssertionError', ''), ChildError('KeyError', 'x'),
                NotImplementedError('x'), ValueError('x'), AssertionError()):
        assert not _retryable(exc), exc


def test_process_layer_errors_are_retried():
    import subprocess
    for exc in (ChildError('OSError', 'personality refused'),
                ChildError('CalledProcessError', 'exit 1'),
                ChildError('FileNotFoundError', 'no exe'),
                OSError('fork'), PermissionError('x'),
                subprocess.CalledProcessError(1, 'app')):
        assert _retryable(exc), exc


# ---------------------------------------------------------------------------
# Divergence repair stops at ignored sites (P-9.1)
# ---------------------------------------------------------------------------

class _Site:
    def __init__(self, path, line=1):
        self.path = path
        self.line = line


class _C:
    def __init__(self, guid):
        self.guid = guid


def test_no_regex_means_no_predicate():
    assert _stop_repair_for(None, {}) is None
    assert _stop_repair_for('', {}) is None


def test_predicate_stops_only_at_ignored_known_sites():
    sites = {'g-hash': _Site('build/x/src/util/hash/sha1dc/ubc_check.c'),
             'g-pack': _Site('build/x/src/libgit2/pack.c')}
    stop = _stop_repair_for('/src/util/hash/', sites)
    assert stop(_C('g-hash'))
    assert not stop(_C('g-pack'))
    assert not stop(_C('g-unknown'))       # unknown guid: repairable, as before
    sites['g-late'] = _Site('build/x/src/util/hash/sha1.c')   # merged later
    assert stop(_C('g-late'))


def test_flipper_recursion_stops_at_ignored_divergence(monkeypatch, tmp_path):
    """flip_branch with stop_repair_at: one solve, then give up with the
    assignment in hand (the driver records DIVERGED); without it the repair
    recurses and enforces the diverging constraint."""
    import z3
    from experiments.branch_flipper import branch_flipper as bf

    x = z3.BitVec('**x', 8)

    class Expr:
        def __init__(self, e):
            self.expression = e

    class Con:
        def __init__(self, guid, e, taken):
            self.guid, self.expr, self.ppt, self._taken = guid, Expr(e), guid, taken

        def runtime_boolean_value(self):
            return self._taken

    target = Con('target', x > 5, False)
    early = Con('early', x < 100, True)   # compatible with x > 5, so a repair can re-solve
    prefix = [early]

    seed = tmp_path / 'seed.bin'
    seed.write_bytes(b'\x00')
    calcs = tmp_path / 'c.calcs'
    calcs.write_text('{}')

    class Translator:
        def translate(self, model):
            return {'**x': model[x].as_long()}

    class Mutator:
        def mutate(self, src, dst, assignment):
            open(dst, 'wb').write(bytes([assignment['**x']]))

    class Runner:
        def calcs_pass(self, save_params, seed_file, extra_options=None):
            calcs.write_text('{}')
            return str(calcs)

    solves = []
    monkeypatch.setattr(bf, '_minimize_file_size_vars', lambda *a, **k: None)
    monkeypatch.setattr(bf, '_prefer_string_safe_bytes', lambda *a, **k: None)
    monkeypatch.setattr(bf, '_model_strlen_vars', lambda *a, **k: None)
    monkeypatch.setattr(bf, '_repair_softly', lambda c: False)
    monkeypatch.setattr(bf, '_add_constraint_to_solver',
                        lambda solver, c: solver.add(c.expr.expression == c.runtime_boolean_value()))
    # The rerun (stubbed): target never flipped, `early` reported as diverged.
    monkeypatch.setattr(bf, '_scan_constraint_directions', lambda f: {'early': False})
    monkeypatch.setattr(bf, '_target_was_flipped_quick', lambda *a: solves.append(1) is None and False)
    monkeypatch.setattr(bf, '_find_first_diverging_quick', lambda pc, d: early)
    monkeypatch.setattr(bf, 'get_file_format', lambda f: 'bin')

    # forward_repair_depth=0: the stubbed rerun has no direction records.
    r = bf.flip_branch(target, str(seed), prefix, Mutator(), Translator(), Runner(),
                       stop_repair_at=lambda c: c.guid == 'early', forward_repair_depth=0)
    assert not r.flipped_branch
    assert r.assignment is not None and r.solver_status == 'sat'
    assert len(solves) == 1                      # no repair recursion

    solves.clear()
    r = bf.flip_branch(target, str(seed), prefix, Mutator(), Translator(), Runner(),
                       forward_repair_depth=0)
    assert not r.flipped_branch
    assert len(solves) == 2                      # repaired once, then "already tried"

    solves.clear()
    r = bf.flip_branch(target, str(seed), prefix, Mutator(), Translator(), Runner(),
                       stop_repair_at=lambda c: False, forward_repair_depth=0)
    assert len(solves) == 2                      # predicate that never stops = default


def test_stop_repair_regex_overrides_ignore_regex():
    """DriverConfig.stop_repair_regex, when set, replaces the ignore regex as
    the repair boundary; None keeps the ignore regex (old behaviour)."""
    from experiments.coverage_driver.driver import DriverConfig
    cfg = DriverConfig(ignore_site_regex='/fuzzers/')
    assert cfg.stop_repair_regex is None
    cfg = DriverConfig(ignore_site_regex='/fuzzers/', stop_repair_regex='/hash/')
    chosen = (cfg.stop_repair_regex if cfg.stop_repair_regex is not None
              else cfg.ignore_site_regex)
    assert chosen == '/hash/'
    cfg = DriverConfig(ignore_site_regex='/fuzzers/', stop_repair_regex='')
    assert _stop_repair_for(cfg.stop_repair_regex, {}) is None
