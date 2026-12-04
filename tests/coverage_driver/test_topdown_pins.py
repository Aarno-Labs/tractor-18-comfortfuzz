"""--top-down ordering, --carry-pins bookkeeping and the harvester's scope."""
import logging

from experiments.coverage_driver import driver as drv
from experiments.coverage_driver.driver import DriverConfig, _Driver, _pin_indices
from experiments.coverage_driver.schedule import Attempt, plan_seed
from experiments.coverage_driver.sites import Site
from experiments.coverage_driver.worklist import SiteCoverage


class _C:
    """A stand-in branch constraint: guid, taken direction, expr identity."""
    def __init__(self, guid, taken=True, expr=None):
        self.guid, self.taken = guid, taken
        self.expr = expr if expr is not None else object()

    def runtime_boolean_value(self):
        return self.taken


def _coverage(sites):
    cov = SiteCoverage()
    for guid, site in sites.items():
        cov.guid_to_site[guid] = site
    return cov


# ---------------------------------------------------------------------------
# top_down: shallowest target first, across sites and ranks
# ---------------------------------------------------------------------------

def test_top_down_orders_by_trace_index():
    s_a, s_b = Site('x.c', 10, 1), Site('x.c', 20, 1)
    # trace: b at 0, a at 1, b again at 2 (rank 1 of b)
    constraints = [_C('b'), _C('a'), _C('b')]
    cov = _coverage({'a': s_a, 'b': s_b})
    default = plan_seed(constraints, cov, 'seed').attempts
    top = plan_seed(constraints, cov, 'seed', top_down=True).attempts
    assert [a.prefix_len for a in top] == sorted(a.prefix_len for a in top)
    assert {(a.site, a.direction, a.index) for a in top} == \
        {(a.site, a.direction, a.index) for a in default}
    # default order is rank-major: both rank-0 attempts before b's rank 1
    assert [a.rank for a in default] == [0, 0, 1]


def test_a_target_only_beyond_the_prefix_limit_is_listed_as_deep():
    s_a, s_b = Site('x.c', 10, 1), Site('x.c', 20, 1)
    # trace: a at 0 and 3, b at 2 and 4; limit 1.  a is in range (its occurrence at 3 is just
    # skipped), b is only beyond the limit: no attempt, but listed once at its shallowest occurrence.
    constraints = [_C('a'), _C('z'), _C('b'), _C('a'), _C('b')]
    plan = plan_seed(constraints, _coverage({'a': s_a, 'b': s_b}), 'seed', top_down=True, max_prefix=1)
    assert [(a.site, a.index) for a in plan.attempts] == [(s_a, 0)]
    assert [(a.site, a.index) for a in plan.deep] == [(s_b, 2)]
    assert plan_seed(constraints, _coverage({'a': s_a, 'b': s_b}), 'seed', top_down=True).deep == ()


# ---------------------------------------------------------------------------
# _pin_indices: constraints the repair pinned, mapped back to trace indices
# ---------------------------------------------------------------------------

def test_pin_indices_excludes_carried_and_foreign_objects():
    constraints = [_C(str(i)) for i in range(6)]
    carried = [constraints[1]]
    enforced = [constraints[1], constraints[4], constraints[2], _C('foreign')]
    assert sorted(_pin_indices(constraints, enforced, carried)) == [2, 4]
    assert _pin_indices(constraints, [], carried) == []
    assert _pin_indices(constraints, carried, carried) == []


# ---------------------------------------------------------------------------
# _carried_pins / _learn_pins on the driver
# ---------------------------------------------------------------------------

def _driver(cfg):
    d = _Driver.__new__(_Driver)
    d.cfg, d.logger = cfg, logging.getLogger('t')
    d.coverage = SiteCoverage()
    return d


def test_carried_pins_only_above_target_and_never_its_own_value():
    shared = object()
    constraints = [_C('0'), _C('1', expr=shared), _C('2'), _C('3', expr=shared), _C('4')]
    d = _driver(DriverConfig(carry_pins=True))
    d._learn_pins([0, 1, 2, 4])
    d._learn_pins([2])                     # duplicates are not re-added
    assert d._seed_pins == [0, 1, 2, 4]
    # target at index 3 shares its expr with index 1: that pin is dropped,
    # index 4 is below the target and dropped, 0 and 2 are carried.
    got = d._carried_pins(constraints, constraints[3], 3)
    assert got == [constraints[0], constraints[2]]
    assert d._carried_pins(constraints, constraints[0], 0) == []


# ---------------------------------------------------------------------------
# harvester: only in-scope directions make a rerun a seed
# ---------------------------------------------------------------------------

def _harvest_driver(tmp_path, **cfg):
    d = _driver(DriverConfig(harvest_divergent=True, **cfg))
    d.saved = []
    d.harvested, d._harvest_pending = 0, []
    d.save_seed = lambda seed, assignment: d.saved.append(seed) or str(tmp_path / 'h.dat')
    d.ingest = lambda p: 1
    return d


def test_harvester_ignores_out_of_scope_novelty(tmp_path):
    inscope, harness = Site('/b/src/lib/p.c', 5, 1), Site('/b/fuzzers/f.c', 9, 1)
    d = _harvest_driver(tmp_path, ignore_site_regex=r'/fuzzers/',
                        include_site_regex=r'/src/lib/')
    d.coverage.guid_to_site = {'in': inscope, 'out': harness}
    d.coverage.covered = {inscope: {True}}
    on_run = d._harvester('seed.dat')
    on_run({}, {'out': False})            # new, but in the harness: not a seed
    assert d.saved == [] and d.harvested == 0
    on_run({}, {'unknown-guid': True})    # unplaceable under a scope: not a seed
    assert d.saved == []
    on_run({}, {'in': True})              # already covered
    assert d.saved == []
    on_run({}, {'in': False})             # new and in scope
    assert d.saved == ['seed.dat'] and d.harvested == 1


def test_harvester_open_scope_counts_unknown_sites(tmp_path):
    d = _harvest_driver(tmp_path)
    d.coverage.guid_to_site = {}
    d._harvester('s')({}, {'g': True})
    assert d.harvested == 1


def test_plan_seed_targets_keep_only_listed_directions():
    """--target-file: a missing direction outside the list is not planned."""
    from experiments.coverage_driver.schedule import plan_seed
    from experiments.coverage_driver.sites import Site
    from experiments.coverage_driver.worklist import SiteCoverage

    class C:
        def __init__(self, guid, value):
            self.guid, self._v = guid, value

        def runtime_boolean_value(self):
            return self._v

    cov = SiteCoverage()
    s1, s2 = Site('a.c', 1, 1, 11), Site('a.c', 2, 1, 22)
    for g, s in (('11', s1), ('22', s2)):
        cov.guid_to_site[g] = s
        cov.kind[s] = 'bool'
        cov.covered[s] = {True}
    cons = [C('11', True), C('22', True)]
    assert len(plan_seed(cons, cov, 'seed', top_down=True).attempts) == 2
    plan = plan_seed(cons, cov, 'seed', top_down=True, targets={(22, False)})
    assert [(a.site, a.direction) for a in plan.attempts] == [(s2, False)]
