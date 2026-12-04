"""--round-attempts: a per-round attempt budget so the inputs a round
produces are attempted from before the initial corpus is exhausted."""
import logging
import os

from experiments.coverage_driver import driver as drv
from experiments.coverage_driver.driver import DriverConfig, _Driver
from experiments.coverage_driver.schedule import Attempt, Plan
from experiments.coverage_driver.sites import Site
from experiments.coverage_driver.worklist import OUTCOME_SOLVED, OUTCOME_UNSAT, SiteCoverage


def _driver(cfg, tmp_path, outcomes):
    """A _Driver with the round loop's collaborators stubbed: every seed
    plans one attempt per site in SITES; _attempt answers from *outcomes*
    (site line -> outcome) and a solved attempt produces a new seed."""
    d = _Driver.__new__(_Driver)
    d.cfg, d.logger, d.progress = cfg, logging.getLogger('t'), None
    d.coverage = SiteCoverage()
    d.seen_hashes, d.total_attempts, d.harvested = set(), 0, 0
    d._harvest_pending, d.unsat_memo, d._forced_scheduled = [], set(), set()
    d.corpus_count, d.corpus_dir, d.run_errors = 0, str(tmp_path), 0
    d.attempt_log = []            # (seed basename, site line)
    d.ingest = lambda s: 0
    d.calcs_for = lambda s: s
    d._load_constraints = lambda c: [object()] * 10
    d._priority = lambda: None
    d._report_progress = lambda rounds: None
    d._extend_pass = lambda: []
    n = {'k': 0}

    def attempt(constraints, a, seed_file):
        d.attempt_log.append((os.path.basename(seed_file), a.site.line))
        o = outcomes.get(a.site.line, OUTCOME_UNSAT)
        d.coverage.record_outcome(a.site, a.direction, o, seed_file)
        if o == OUTCOME_SOLVED:
            d.coverage.covered.setdefault(a.site, set()).add(a.direction)
            n['k'] += 1
            p = tmp_path / ('gen%03d.bin' % n['k'])
            p.write_bytes(b'x' * (100 + n['k']))   # bigger than any corpus seed
            return o, str(p)
        return o, None
    d._attempt = attempt
    return d


SITES = [Site('a.c', ln, 1) for ln in (10, 20, 30)]


def _plan(constraints, coverage, seed_file, **kw):
    atts = [Attempt(i, s, True, 0, 1, i) for i, s in enumerate(SITES)
            if not coverage.is_covered(s, True)]
    return Plan(atts, 0, len(atts))


def _corpus(tmp_path, n):
    seeds = []
    for i in range(n):
        p = tmp_path / ('seed%02d.bin' % i)
        p.write_bytes(b's' * (i + 1))
        seeds.append(str(p))
    return seeds


def test_without_budget_round_one_takes_the_whole_cap(monkeypatch, tmp_path):
    monkeypatch.setattr(drv, 'plan_seed', _plan)
    monkeypatch.setattr(drv, 'drop_escalations', lambda plan, *a: plan)
    d = _driver(DriverConfig(max_attempts=6, max_rounds=3, unsat_defer=None),
                tmp_path, {10: OUTCOME_SOLVED})
    r = d.run(_corpus(tmp_path, 4))
    assert r.stop_reason == 'max_attempts'
    assert len(r.rounds) == 1
    assert not any(s.startswith('gen') for s, _ in d.attempt_log)


def test_budget_carries_unplanned_seeds_behind_new_inputs(monkeypatch, tmp_path):
    monkeypatch.setattr(drv, 'plan_seed', _plan)
    monkeypatch.setattr(drv, 'drop_escalations', lambda plan, *a: plan)
    d = _driver(DriverConfig(max_attempts=12, max_rounds=3, unsat_defer=None,
                             round_attempts=4), tmp_path, {10: OUTCOME_SOLVED})
    r = d.run(_corpus(tmp_path, 4))
    # Round 1: seed00 plans 3 sites, seed01 gets one attempt (site 20 -- site
    # 10 is covered) before the budget; seed01..seed03 carry over.
    assert r.rounds[0].attempts == 4
    assert d.attempt_log[:4] == [('seed00.bin', 10), ('seed00.bin', 20),
                                 ('seed00.bin', 30), ('seed01.bin', 20)]
    # Round 2 starts from the flip solution, then the carried seeds; the
    # attempt seed01 already made is not repeated.
    r2 = d.attempt_log[4:8]
    assert r2[0][0] == 'gen001.bin'
    assert ('seed01.bin', 20) not in r2
    assert ('seed01.bin', 30) in r2
    assert len(r.rounds) >= 2 and r.rounds[1].attempts == 4


def test_budget_alone_does_not_end_the_run(monkeypatch, tmp_path):
    """A round that is only budget-limited is not saturation: the run goes on
    until the carried seeds are planned or max_attempts/max_rounds hits."""
    monkeypatch.setattr(drv, 'plan_seed', _plan)
    monkeypatch.setattr(drv, 'drop_escalations', lambda plan, *a: plan)
    d = _driver(DriverConfig(max_attempts=None, max_rounds=None, unsat_defer=None,
                             round_attempts=2), tmp_path, {})
    r = d.run(_corpus(tmp_path, 3))
    assert r.stop_reason == 'saturated'
    assert [rd.attempts for rd in r.rounds] == [2, 2, 2, 2, 1]
    assert len(d.attempt_log) == 9
