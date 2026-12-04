"""--global-top-down: one queue over the pool, shallowest target first, with
produced inputs queued at once."""
import logging
import os
import re

from experiments.coverage_driver import driver as drv
from experiments.coverage_driver.driver import DriverConfig, _Driver
from experiments.coverage_driver.schedule import Attempt, Plan
from experiments.coverage_driver.sites import Site
from experiments.coverage_driver.worklist import (
    OUTCOME_DIVERGED, OUTCOME_SOLVED, OUTCOME_UNSAT, SiteCoverage,
)

S = {ln: Site('a.c', ln, 1) for ln in (10, 20, 30, 40) + tuple(range(100, 110))}


def _driver(tmp_path, plans, outcomes, **cfg):
    """plans: seed basename -> [(prefix, line)], outcomes: (seed, line) -> outcome.
    A solved attempt produces gen<N>; a diverged one with a 'harvest' entry
    produces a harvested seed instead."""
    d = _Driver.__new__(_Driver)
    d.cfg = DriverConfig(global_top_down=True, **cfg)
    d.logger, d.progress = logging.getLogger('t'), None
    d.coverage = SiteCoverage()
    d.seen_hashes, d.total_attempts, d.harvested = set(), 0, 0
    d._harvest_pending, d.run_errors = [], 0
    d.corpus_count, d.corpus_dir = 0, str(tmp_path)
    d.ingested = []
    d.ingest = lambda s: d.ingested.append(os.path.basename(s)) or 0
    d.calcs_for = lambda s: s
    d._load_constraints = lambda c, limit=None: [object()] * 60
    d.log = []
    d.repairs = []
    n = {'k': 0}

    def plan_for(seed):
        atts = [Attempt(p, S[ln], True, 0, 1, p) for p, ln in plans.get(os.path.basename(seed), [])
                if not d.coverage.is_covered(S[ln], True)]
        mp = d.cfg.max_prefix
        if mp is not None:                                       # as plan_seed: beyond the limit -> deep
            return Plan([a for a in atts if a.prefix_len <= mp], 0, len(atts),
                        tuple(a for a in atts if a.prefix_len > mp))
        return Plan(atts, 0, len(atts))
    d._plan_for = plan_for

    def attempt(constraints, a, seed, repair=True):
        key = (os.path.basename(seed), a.site.line)
        d.log.append(key)
        d.repairs.append(repair)
        o = outcomes.get(key, OUTCOME_UNSAT)
        d.coverage.record_outcome(a.site, a.direction, o, seed)
        if o == OUTCOME_SOLVED:
            d.coverage.covered.setdefault(a.site, set()).add(a.direction)
            n['k'] += 1
            p = tmp_path / ('gen%d' % n['k'])
            p.write_bytes(b'x')
            return o, str(p)
        if o == 'harvest':
            p = tmp_path / ('harv%d' % n['k'])
            n['k'] += 1
            p.write_bytes(b'h')
            d._harvest_pending.append(str(p))
            return OUTCOME_DIVERGED, None
        return o, None
    d._attempt = attempt
    return d


def _seeds(tmp_path, names):
    out = []
    for nm in names:
        p = tmp_path / nm
        p.write_bytes(b's')
        out.append(str(p))
    return out


def test_shallowest_across_seeds_and_new_inputs_jump_the_queue(tmp_path):
    plans = {'s1': [(5, 10), (50, 20)], 's2': [(7, 30)],
             'gen1': [(2, 40)]}        # produced by flipping (s1, 10)
    d = _driver(tmp_path, plans, {('s1', 10): OUTCOME_SOLVED, ('gen1', 40): OUTCOME_SOLVED})
    r = d.run(_seeds(tmp_path, ['s1', 's2']))
    # s1@5 first; gen1 (prefix 2) is planned at once and beats s2@7 and s1@50
    assert d.log == [('s1', 10), ('gen1', 40), ('s2', 30), ('s1', 20)]
    assert r.stop_reason == 'saturated'
    assert r.rounds[0].solved == 2 and r.rounds[0].unsat == 2
    assert r.rounds[0].seeds == ('gen1', 'gen2')
    assert 'gen1' not in d.ingested          # produced inputs were ingested by _attempt


def test_harvested_divergent_run_is_queued_without_repair(tmp_path):
    plans = {'s1': [(3, 10), (9, 20)], 'harv0': [(1, 30)]}
    d = _driver(tmp_path, plans, {('s1', 10): 'harvest', ('harv0', 30): OUTCOME_SOLVED},
                no_repair=True)
    r = d.run(_seeds(tmp_path, ['s1']))
    assert d.log == [('s1', 10), ('harv0', 30), ('s1', 20)]
    assert r.rounds[0].diverged == 1 and r.rounds[0].solved == 1
    assert r.rounds[0].seeds[0] == 'harv0'


def test_round_chunks_and_max_attempts(tmp_path):
    plans = {'s1': [(1, 10), (2, 20), (3, 30), (4, 40)]}
    d = _driver(tmp_path, plans, {}, round_attempts=2, max_attempts=3)
    r = d.run(_seeds(tmp_path, ['s1']))
    assert r.stop_reason == 'max_attempts'
    assert [x.attempts for x in r.rounds] == [2, 1]
    assert len(d.log) == 3


def test_solved_target_drops_its_deeper_instances(tmp_path):
    plans = {'s1': [(1, 10), (6, 10), (8, 20)]}
    d = _driver(tmp_path, plans, {('s1', 10): OUTCOME_SOLVED})
    d.run(_seeds(tmp_path, ['s1']))
    assert d.log == [('s1', 10), ('s1', 20)]


def test_direction_unsat_from_enough_seeds_is_skipped_elsewhere(tmp_path):
    plans = {'s1': [(1, 10), (5, 20)], 's2': [(1, 10)], 's3': [(1, 10)], 's4': [(1, 10)]}
    d = _driver(tmp_path, plans, {}, unsat_defer=2)
    d.run(_seeds(tmp_path, ['s1', 's2', 's3', 's4']))
    assert d.log.count(('s1', 10)) + d.log.count(('s2', 10)) \
        + d.log.count(('s3', 10)) + d.log.count(('s4', 10)) == 2
    assert ('s1', 20) in d.log


def test_an_attempt_that_leaves_its_target_untaken_counts_whatever_input_it_kept(tmp_path):
    plans = {'s1': [(1, 10)], 's2': [(1, 10)], 's3': [(1, 10)], 's4': [(1, 10)]}
    d = _driver(tmp_path, plans, {('s1', 10): OUTCOME_DIVERGED, ('s2', 10): OUTCOME_DIVERGED,
                                  ('s3', 10): OUTCOME_DIVERGED}, unsat_defer=2)
    d.run(_seeds(tmp_path, ['s1', 's2', 's3', 's4']))
    assert len(d.log) == 2
    plans = {'s1': [(1, 10)], 's2': [(1, 10)], 's3': [(1, 10)]}
    # A divergence that kept an input (a harvest of another direction, a re-seed) counts too:
    # the kept input is queued, the target it did not take is no closer.
    d = _driver(tmp_path, plans, {('s1', 10): 'harvest', ('s2', 10): 'harvest'}, unsat_defer=2)
    d.run(_seeds(tmp_path, ['s1', 's2', 's3']))
    assert [k for k in d.log if k[1] == 10] == [('s1', 10), ('s2', 10)]


def test_first_pass_tries_each_target_once_without_repair_then_repairs(tmp_path):
    names = ['s1', 's2', 's3']
    plans = {n: [(1, 10), (5, 20)] for n in names}
    d = _driver(tmp_path, plans, {('s1', 10): OUTCOME_DIVERGED}, unsat_defer=2, first_pass_once=True)
    d.run(_seeds(tmp_path, names))
    # pass 1: one seed per target, no repair.  pass 2 (limit 2, repair): the attempt whose run
    # left the path is made again, and each target gets its second seed at most.
    assert d.log == [('s1', 10), ('s1', 20), ('s1', 10), ('s2', 20)]
    assert d.repairs == [False, False, True, True]


def test_target_beyond_the_prefix_limit_gets_one_try_if_nothing_attempted_it(tmp_path):
    plans = {'s1': [(5, 10)], 's2': [(50, 20)], 's3': [(40, 20), (55, 10)]}
    d = _driver(tmp_path, plans, {}, unsat_defer=2, first_pass_once=True, deep_once=True,
                max_prefix=10, unsat_defer_retry=True)
    d.run(_seeds(tmp_path, ['s1', 's2', 's3']))
    # line 20 is only reached beyond the limit: one try, from the seed that reaches it most
    # shallowly, without repair, and never again.  Line 10 had an attempt within the limit, so
    # its deep occurrence is left alone.
    assert d.log == [('s1', 10), ('s3', 20)]
    assert d.repairs == [False, False]


def test_with_a_target_file_each_target_a_trace_holds_is_logged_once(tmp_path, caplog, monkeypatch):
    for ln in (10, 20, 30):                                      # a target file names DFSan ids
        monkeypatch.setitem(S, ln, Site('a.c', ln, 1, 100 + ln))
    # Line 20 is only beyond the prefix limit and, without deep_once, gets no attempt; line 30
    # waits in the queue when the attempt cap ends the run.  Both must still be on record, or
    # the account would say of them that no trace has their condition on input.
    plans = {'s1': [(5, 10), (8, 30)], 's2': [(50, 20), (6, 10)]}
    d = _driver(tmp_path, plans, {}, unsat_defer=5, max_prefix=10, max_attempts=1)
    d.targets = {(S[ln].inst, True) for ln in (10, 20, 30)}
    d._target_seeds = {str(tmp_path / 's1'), str(tmp_path / 's2')}
    with caplog.at_level(logging.INFO, logger='t'):
        d.run(_seeds(tmp_path, ['s1', 's2']))
    assert d.log == [('s1', 10)]
    seen = sorted(m.group(1, 2) for m in map(
        lambda r: re.search(r' target \S+#(\d+) => True in a trace at prefix (\d+) ', r.getMessage()),
        caplog.records) if m)
    assert seen == sorted([(str(S[10].inst), '5'), (str(S[30].inst), '8'), (str(S[20].inst), '50')])


def test_without_deep_once_a_target_beyond_the_prefix_limit_is_never_queued(tmp_path):
    plans = {'s1': [(5, 10)], 's2': [(50, 20)]}
    d = _driver(tmp_path, plans, {}, unsat_defer=5, max_prefix=10)
    d.run(_seeds(tmp_path, ['s1', 's2']))                        # the queue runs dry
    assert d.log == [('s1', 10)]


def test_first_pass_solved_target_is_not_tried_again(tmp_path):
    plans = {'s1': [(1, 10)], 's2': [(1, 10)]}
    d = _driver(tmp_path, plans, {('s1', 10): OUTCOME_SOLVED}, unsat_defer=5, first_pass_once=True)
    d.run(_seeds(tmp_path, ['s1', 's2']))
    assert d.log == [('s1', 10)] and d.repairs == [False]


def test_cached_seed_gets_its_own_string_metadata_back_and_attempts_load_a_prefix(tmp_path, monkeypatch):
    from util.metadata import Metadata
    monkeypatch.setenv('COMFORT_MODEL_STRLEN', '1')
    d = _driver(tmp_path, {}, {}, max_prefix=10, constraints_cache=2)
    u = Metadata._universe

    def load(calcs, limit=None):
        Metadata._StringMetadatas[u] = [{'trace': calcs}]
        Metadata._IndexOfMetadatas[u] = [{'trace': calcs}]
        return [calcs] * (50 if limit is None else limit)
    d._load_constraints = load
    try:
        assert len(d._constraints_for('a', 'a')) == 50                  # planning reads the whole trace
        assert len(d._constraints_for('b', 'b', need=5)) == 11          # an attempt: up to max_prefix
        assert Metadata._StringMetadatas[u] == [{'trace': 'b'}]
        assert d._constraints_for('a', 'a', need=5)[0] == 'a'           # cache hit
        assert Metadata._StringMetadatas[u] == [{'trace': 'a'}]
        assert Metadata._IndexOfMetadatas[u] == [{'trace': 'a'}]
        assert len(d._constraints_for('b', 'b', need=30)) == 30         # a target beyond the limit
        assert len(d._constraints_for('b', 'b')) == 50                  # a prefix does not serve planning
    finally:
        Metadata.reset_universe()


def test_byte_signature_attempts_queue_after_every_real_direction(tmp_path):
    # s1's head is a sig attempt at prefix 2 (direction covered elsewhere);
    # s2's real target at prefix 9 and s1's own real target at 30 run first.
    plans = {'s1': [(2, 10), (30, 20)], 's2': [(9, 30)]}
    d = _driver(tmp_path, plans, {('s2', 30): OUTCOME_SOLVED})
    orig = d._plan_for

    def plan_for(seed):
        p = orig(seed)
        atts = [a._replace(sig=frozenset({'b2'})) if a.site.line == 10 else a
                for a in p.attempts]
        return Plan(atts, 0, len(atts))
    d._plan_for = plan_for
    d.run(_seeds(tmp_path, ['s1', 's2']))
    assert d.log == [('s2', 30), ('s1', 20), ('s1', 10)]


def test_same_byte_signature_is_tried_once_across_the_pool(tmp_path):
    plans = {'s1': [(2, 10)], 's2': [(2, 10)], 's3': [(2, 10)]}
    d = _driver(tmp_path, plans, {})
    orig = d._plan_for
    d._plan_for = lambda seed: Plan([a._replace(sig=frozenset({'b2'}))
                                     for a in orig(seed).attempts], 0, 1)
    d.run(_seeds(tmp_path, ['s1', 's2', 's3']))
    assert d.log == [('s1', 10)]


def test_unsat_defer_retry_puts_the_skipped_attempts_back(tmp_path):
    names = ['s1', 's2', 's3', 's4', 's5']
    plans = {n: [(1, 10), (5, 20)] for n in names}
    d = _driver(tmp_path, plans, {}, unsat_defer=2, unsat_defer_retry=True)
    res = d.run(_seeds(tmp_path, names))
    assert sorted(d.log) == sorted((n, p) for n in names for p in (10, 20))   # nothing is left untried
    assert [p for _, p in d.log[:4]] == [10, 10, 20, 20]                      # the cheap wide pass still comes first
    assert res.stop_reason == 'saturated'


def _parallel(d, tmp_path, secs, outcomes=None):
    """Give the stub driver a real _attempt_gen: each attempt forks a child that sleeps *secs*
    (per (seed, line), default 0.3) and answers with the outcome to book."""
    import time
    from experiments.coverage_driver.driver import AttemptTimedOut
    d._sweep_logs = lambda names=None: None

    def gen(constraints, a, seed, block=None, repair=True):
        key = (os.path.basename(seed), a.site.line)
        d.log.append(key)
        d.repairs.append(repair)

        def child():
            time.sleep(secs.get(key, 0.3))
            return (outcomes or {}).get(key, OUTCOME_UNSAT)
        try:
            o = yield child
        except AttemptTimedOut:
            o = 'timeout'
        d.done.append((key, o))
        d.coverage.record_outcome(a.site, a.direction, OUTCOME_UNSAT if o == 'timeout' else o, seed)
        if o == OUTCOME_SOLVED:
            d.coverage.covered.setdefault(a.site, set()).add(a.direction)
            p = tmp_path / ('gen_%s_%d' % key)
            p.write_bytes(('%s%d' % key).encode())
            return o, str(p)
        return ('timeout' if o == 'timeout' else o), None
    d._attempt_gen = gen
    d.done = []


def test_attempt_jobs_runs_children_side_by_side_and_books_every_result(tmp_path):
    import time
    names = ['s%d' % i for i in range(8)]
    plans = {n: [(1, 100 + i)] for i, n in enumerate(names)}        # eight different directions
    d = _driver(tmp_path, plans, {}, attempt_jobs=4, attempt_timeout=20)
    _parallel(d, tmp_path, {})
    t0 = time.monotonic()
    res = d.run(_seeds(tmp_path, names))
    wall = time.monotonic() - t0
    assert sorted(k for k, _ in d.done) == sorted((n, 100 + i) for i, n in enumerate(names))
    assert wall < 8 * 0.3 * 0.75                                   # one at a time would take 2.4 s
    assert res.rounds[-1].attempts == 8 and res.rounds[-1].unsat == 8 and res.stop_reason == 'saturated'


def test_attempt_jobs_solved_input_is_queued_and_a_timeout_is_one_attempt(tmp_path):
    plans = {'s1': [(1, 10)], 's2': [(1, 20)], 's3': [(1, 30)], 'gen_s1_10': [(2, 40)]}
    d = _driver(tmp_path, plans, {}, attempt_jobs=3, attempt_timeout=1)
    _parallel(d, tmp_path, {('s2', 20): 30}, {('s1', 10): OUTCOME_SOLVED})
    res = d.run(_seeds(tmp_path, ['s1', 's2', 's3']))
    got = dict(d.done)
    assert got[('s1', 10)] == OUTCOME_SOLVED and got[('s2', 20)] == 'timeout' and got[('s3', 30)] == OUTCOME_UNSAT
    assert ('gen_s1_10', 40) in got                                # the solved input's own attempt ran
    assert sum(r.attempts for r in res.rounds) == 4


def test_attempt_jobs_rounds_and_max_attempts(tmp_path):
    names = ['s%d' % i for i in range(7)]
    plans = {n: [(1, 100 + i)] for i, n in enumerate(names)}
    d = _driver(tmp_path, plans, {}, attempt_jobs=3, attempt_timeout=20, round_attempts=3, max_attempts=5)
    _parallel(d, tmp_path, {k: 0.05 for k in [(n, 100 + i) for i, n in enumerate(names)]})
    res = d.run(_seeds(tmp_path, names))
    assert [r.attempts for r in res.rounds] == [3, 2] and res.stop_reason == 'max_attempts'


def test_attempt_jobs_counts_running_attempts_toward_the_limit(tmp_path):
    names = ['s1', 's2', 's3', 's4']
    plans = {n: [(1, 10)] for n in names}                 # one target, offered by four seeds
    d = _driver(tmp_path, plans, {}, attempt_jobs=4, attempt_timeout=20, unsat_defer=1)
    _parallel(d, tmp_path, {})
    d.run(_seeds(tmp_path, names))
    assert len(d.done) == 1                               # not four at once before the first result


def test_attempt_jobs_first_pass_then_repair(tmp_path):
    names = ['s1', 's2']
    plans = {n: [(1, 10)] for n in names}
    d = _driver(tmp_path, plans, {}, attempt_jobs=2, attempt_timeout=20, unsat_defer=2, first_pass_once=True)
    _parallel(d, tmp_path, {}, outcomes={('s1', 10): OUTCOME_DIVERGED, ('s2', 10): OUTCOME_DIVERGED})
    d.run(_seeds(tmp_path, names))
    # one try without repair, then one with (from either seed: both sit at the same depth);
    # the limit of 2 counts the attempt still running, so the other seed is not started beside it
    assert d.log[0] == ('s1', 10) and len(d.log) == 2 and d.repairs == [False, True]
