"""The AFL arm's measurement discipline, unit-tested without AFL++.

What is load-bearing: the preregistered stop rule's exact thresholds,
content-addressed staging (the defence against the basename-keyed profraw
cache), and the inventory hash (which decides whether two numbers may be
compared at all).
"""
import json

import pytest

from experiments.coverage_driver import afl_arm
from experiments.coverage_driver.afl_arm import Measurement, Protocol


def m(covered, count=1000, inv='sha256:x'):
    return Measurement(branch_count=count, branch_covered=covered,
                       branch_percent=100.0 * covered / count,
                       inventory_hash=inv)


# -- stop rule ---------------------------------------------------------------

def test_stops_when_below_both_thresholds():
    # +9 directions on 1000 = +0.9pp: under 2pp and under 10 directions.
    assert afl_arm.should_stop(m(100), m(109), Protocol())


def test_exactly_two_pp_continues():
    # Thresholds are exclusive: adding exactly 2pp keeps the arm going.
    assert not afl_arm.should_stop(m(100), m(120), Protocol())


def test_exactly_ten_directions_continues():
    assert not afl_arm.should_stop(m(100), m(110), Protocol())


def test_many_directions_but_small_pp_continues():
    # A big denominator makes 50 new directions worth only 0.05pp -- the
    # direction threshold exists precisely so that still counts as progress.
    assert not afl_arm.should_stop(m(1000, count=100000),
                                   m(1050, count=100000), Protocol())


# -- content-addressed staging -----------------------------------------------

def _mk(tmp_path, name, content):
    p = tmp_path / name
    p.write_bytes(content)
    return str(p)


def test_staging_is_content_addressed_and_dedupes(tmp_path):
    pool = str(tmp_path / 'pool')
    a = _mk(tmp_path, 'id:000000,orig:a', b'AAAA')
    b = _mk(tmp_path, 'id:000001,orig:b', b'BBBB')
    same_as_a = _mk(tmp_path, 'id:000002,orig:c', b'AAAA')

    res = afl_arm.stage_files([a, b, same_as_a], pool, 'bin')
    assert res == afl_arm.StageResult(new=2, duplicates=1, total=2)
    names = sorted(f.split('.')[0] for f in
                   __import__('os').listdir(pool))
    assert all(len(n) == afl_arm.HASH_PREFIX_LEN for n in names)
    assert all(f.endswith('.bin') for f in __import__('os').listdir(pool))

    # Idempotent across calls: restaging the same content adds nothing.
    res2 = afl_arm.stage_files([a, b], pool, 'bin')
    assert res2 == afl_arm.StageResult(new=0, duplicates=2, total=2)


def test_pool_excludes_taint_sidecars(tmp_path):
    seed = _mk(tmp_path, 'input.resp', b'+OK\r\n')
    _mk(tmp_path, 'input.resp.calcs', b'{"extra": []}')
    (tmp_path / 'subdir').mkdir()
    assert afl_arm.list_pool(str(tmp_path)) == [seed]
    # Existing sidecars must not inflate staging totals either.
    res = afl_arm.stage_files([], str(tmp_path), 'resp')
    assert res.total == 1


def test_prefix_collision_falls_back_to_full_digest(tmp_path, monkeypatch):
    """Two different contents whose digests share the 16-char prefix must not
    silently merge -- that is exactly the stale-profile bug this exists to
    prevent.  Forced with a stub hash; sha256 makes it astronomically rare."""
    fake = {'A': 'aa' * 32, 'B': 'aa' * 8 + 'bb' * 24}   # same 16-char prefix
    monkeypatch.setattr(afl_arm, 'sha256_file',
                        lambda p: fake[open(p).read(1)])
    pool = str(tmp_path / 'pool')
    a = _mk(tmp_path, 'a', b'A')
    b = _mk(tmp_path, 'b', b'B')
    res = afl_arm.stage_files([a, b], pool, 'bin')
    assert res.new == 2 and res.total == 2
    names = sorted(__import__('os').listdir(pool))
    assert names[0] == 'aa' * 8 + '.bin'
    assert names[1] == fake['B'] + '.bin'


# -- llvm-cov export parsing -------------------------------------------------

def export_json(files):
    covered = total = 0
    for _, branches in files:
        for br in branches:
            total += 2
            covered += (1 if br[4] else 0) + (1 if br[5] else 0)
    return {'data': [{
        'files': [{'filename': name,
                   'branches': [list(br) for br in branches]}
                  for name, branches in files],
        'totals': {'branches': {'count': total, 'covered': covered,
                                'percent': 100.0 * covered / total if total else 0}},
    }]}


BR1 = (10, 5, 10, 20, 7, 3, 0, 0, 4)     # both directions taken
BR2 = (30, 1, 30, 9, 5, 0, 0, 0, 4)      # true only
BR3 = (40, 2, 40, 6, 0, 0, 0, 0, 4)      # never


def test_branch_totals_count_directions():
    count, covered, percent = afl_arm.branch_totals(
        export_json([('x.c', [BR1, BR2, BR3])]))
    assert (count, covered) == (6, 3)
    assert percent == pytest.approx(50.0)


def test_inventory_hash_ignores_counts_and_order():
    """The hash identifies the build's branch inventory: permuting files or
    changing execution counts must not move it."""
    h1 = afl_arm.inventory_hash(export_json([('x.c', [BR1, BR2]),
                                             ('y.c', [BR3])]))
    hot = (10, 5, 10, 20, 999, 999, 0, 0, 4)   # BR1 with different counts
    h2 = afl_arm.inventory_hash(export_json([('y.c', [BR3]),
                                             ('x.c', [BR2, hot])]))
    assert h1 == h2
    moved = (11, 5, 11, 20, 7, 3, 0, 0, 4)     # BR1 on another line
    h3 = afl_arm.inventory_hash(export_json([('x.c', [moved, BR2]),
                                             ('y.c', [BR3])]))
    assert h3 != h1


def test_measure_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(afl_arm, 'run_export',
                        lambda *a, **k: export_json([('x.c', [BR1, BR2])]))
    got = afl_arm.measure('bin', 'p.profdata')
    assert got.branch_count == 4 and got.branch_covered == 3
    assert got.inventory_hash.startswith('sha256:')


# -- snapshots and stats -----------------------------------------------------

def test_snapshot_dir_copies_files_and_tolerates_absence(tmp_path):
    src = tmp_path / 'queue'
    src.mkdir()
    (src / 'id:000000').write_bytes(b'x')
    (src / '.state').mkdir()                      # afl metadata dir: skipped
    dest = str(tmp_path / 'snap')
    assert afl_arm.snapshot_dir(str(src), dest) == 1
    assert afl_arm.snapshot_dir(str(tmp_path / 'crashes'), dest + '2') == 0


def test_read_fuzzer_stats(tmp_path):
    d = tmp_path / 'out' / 'default'
    d.mkdir(parents=True)
    (d / 'fuzzer_stats').write_text(
        "execs_done        : 123456\ncorpus_count      : 42\n"
        "last_find         : 1725000000\n")
    stats = afl_arm.read_fuzzer_stats(str(tmp_path / 'out'))
    assert stats['execs_done'] == '123456'
    assert stats['corpus_count'] == '42'
    assert afl_arm.read_fuzzer_stats(str(tmp_path / 'nowhere')) == {}


# -- replay completeness (§3b: partial merges undercount) ---------------------

class _FakeInst:
    def __init__(self, analysis_dir):
        self.analysis_dir = analysis_dir


def test_missing_profiles_detects_gaps(tmp_path):
    from util.coverage_runner import CoverageRunner
    runner = CoverageRunner(None, _FakeInst(str(tmp_path / 'replay')))
    seeds = [str(tmp_path / n) for n in ('aa.bin', 'bb.bin')]
    (tmp_path / 'replay' / 'aa.bin.profraw').write_bytes(b'p')
    assert runner.missing_profiles(seeds) == [str(tmp_path / 'bb.bin')]
    (tmp_path / 'replay' / 'bb.bin.profraw').write_bytes(b'p')
    assert runner.missing_profiles(seeds) == []


# -- arm directory reuse guard ------------------------------------------------

def _wrapper(monkeypatch):
    from experiments.coverage_driver import run_afl_arm_on as w
    from util.app_info.app_info_util import AppInfo
    monkeypatch.setattr(w, 'get_app_info',
                        lambda *a, **k: AppInfo(app_name='t', exe_name='t',
                                                soft_timeout=1, hard_timeout=1))
    return w


def _args(arm_dir, overwrite=False):
    import argparse
    return argparse.Namespace(app='t_info', app_args={}, arm_dir=arm_dir,
                              overwrite=overwrite, round_secs=1, max_rounds=1,
                              stop_pp=2.0, stop_directions=10)


def _logger():
    import logging
    return logging.getLogger('test-afl-arm')


def test_rerun_on_used_arm_dir_is_refused(tmp_path, monkeypatch):
    """A previous run's pool/replay profiles must never leak into a new
    baseline: a non-empty arm directory is a hard failure, with the marker."""
    w = _wrapper(monkeypatch)
    arm = tmp_path / 'arm'
    arm.mkdir()
    (arm / 'corpus').mkdir()
    monkeypatch.setattr(w, 'run_arm',
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError('must not reach run_arm')))
    assert w.main(_args(str(arm)), _logger()) == 1
    assert (arm / 'FAILED').exists()
    assert 'not empty' in (arm / 'FAILED').read_text()


def test_overwrite_starts_fresh_and_runs(tmp_path, monkeypatch):
    w = _wrapper(monkeypatch)
    arm = tmp_path / 'arm'
    (arm / 'corpus').mkdir(parents=True)
    (arm / 'corpus' / 'stale.bin').write_bytes(b'old')
    seen = {}

    def fake_run_arm(args, info, arm_dir, protocol, logger):
        seen['left_overs'] = list(__import__('os').listdir(arm_dir)) \
            if __import__('os').path.isdir(arm_dir) else []
        return 0

    monkeypatch.setattr(w, 'run_arm', fake_run_arm)
    assert w.main(_args(str(arm), overwrite=True), _logger()) == 0
    assert seen['left_overs'] == []


def test_unexpected_exception_leaves_failed_marker(tmp_path, monkeypatch):
    """The §3b.8 guarantee covers crashes, not only anticipated failures."""
    w = _wrapper(monkeypatch)
    arm = tmp_path / 'arm'

    def boom(*a, **k):
        raise RuntimeError('disk on fire')

    monkeypatch.setattr(w, 'run_arm', boom)
    assert w.main(_args(str(arm)), _logger()) == 1
    assert 'RuntimeError' in (arm / 'FAILED').read_text()


# -- solver tri-state ---------------------------------------------------------

def test_no_assignment_outcome_mapping():
    """Only a real Z3 'unsat' supports the UNSAT claim; 'unknown' is a
    timeout, and anything else is unresolved."""
    from experiments.coverage_driver import driver
    from experiments.coverage_driver.worklist import (
        OUTCOME_ERROR, OUTCOME_TIMEOUT, OUTCOME_UNSAT,
    )
    assert driver._no_assignment_outcome('unsat') == OUTCOME_UNSAT
    assert driver._no_assignment_outcome('unknown') == OUTCOME_TIMEOUT
    assert driver._no_assignment_outcome('sat') == OUTCOME_ERROR
    assert driver._no_assignment_outcome(None) == OUTCOME_ERROR


def test_branch_flip_result_carries_solver_status():
    from experiments.branch_flipper.flipper_util.config import BranchFlipResult
    legacy = BranchFlipResult(False, None, [], None)   # 4-arg construction
    assert legacy.solver_status is None
    assert BranchFlipResult(False, None, [], None,
                            solver_status='unsat').solver_status == 'unsat'


def test_round_report_names_its_seeds():
    """The report must say which corpus files each round produced -- the
    orchestrator stages exactly those to measure llvm coverage at every
    driver-round boundary (the §3a curve).  Also guards the NamedTuple
    default ordering: every field after the counters has a default."""
    from experiments.coverage_driver.driver import RoundReport
    r = RoundReport(number=1, extended=0, attempts=3, solved=1, unsat=1,
                    timeout=0, diverged=0, ingest_directions=4,
                    flip_directions=2, new_seeds=1, skipped_long_prefix=0)
    assert r.seeds == () and r.wall_secs == 0.0
    r = r._replace(seeds=('0001.bin',), wall_secs=2.5)
    assert dict(r._asdict())['seeds'] == ('0001.bin',)
