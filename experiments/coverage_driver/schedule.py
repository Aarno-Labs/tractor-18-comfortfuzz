"""Loop-aware target scheduling.

The branch flipper walks a seed's constraint trace backwards::

    for i in range(len(constraints) - 1, -1, -1):
        target_branch    = constraints[i]
        path_constraints = constraints[:i]

and dedups attempts on ``(seed, guid, direction)``.  Together those two choices
mean each branch gets exactly one attempt, made against its *deepest* dynamic
occurrence -- the longest path prefix and the largest formula.  For a branch
inside a loop that is the worst instance to pick.  Measured on
a binary-format parser, one advance-position check can have 600 dynamic
instances in a 5-seed corpus; the backwards walk starts at instance 600, and if
that solve times out, instance 1 -- which is trivial -- is never tried.

Backwards-first is a reasonable default for bug-finding: flipping a late
constraint perturbs the input least, so the mutated run is likelier to follow
the intended path.  For a coverage objective the trade-off inverts, because we
do not care *which* iteration reaches the branch, only that some input does.

This module therefore groups a seed's constraint trace by source site and
schedules the **shallowest instance first**, escalating to deeper instances
only when a shallow solve comes back unsat.  Escalation is not redundant work:
a branch may be genuinely unsatisfiable on iteration 1 and satisfiable on
iteration 5, because the path prefix differs.
"""
import os
import re
from collections import defaultdict
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from util.dfsan import SwitchConstraint
from util.comfort_json import open_maybe_gzip
from util.sinks import Constraint

from experiments.coverage_driver.sites import Site, all_directions
from experiments.coverage_driver.worklist import SiteCoverage, Target


class Attempt(NamedTuple):
    """One scheduled flip: constraint at *index* should be driven to *direction*."""
    index: int              # position in the seed's constraint trace
    site: Site
    direction: object       # bool for branches, int|None for switch arms
    rank: int               # 0 = shallowest occurrence of this site, 1 = next, ...
    occurrences: int        # how many times this site appears in this trace
    prefix_len: int         # == index; the number of constraints the solver must preserve
    # A retargeting flip (driver --retarget-carried): attempted even when the
    # direction is already covered by some other seed, because the point is to
    # build THIS seed with the selecting branch flipped so a carried site
    # downstream of it changes value.
    forced: bool = False
    # Byte signature (--byte-signatures): the input bytes this occurrence's
    # condition reads.  Set only for attempts scheduled because the direction
    # was never taken over *these* bytes in this seed, although it is covered
    # elsewhere; such attempts are not skipped as "already covered".
    sig: Optional[frozenset] = None

    def short(self) -> str:
        loop = " loop=%d" % self.occurrences if self.occurrences > 1 else ""
        forced = " forced" if self.forced else ""
        sig = " sig=%s" % _sig_short(self.sig) if self.sig is not None else ""
        return "%s => %s (rank=%d prefix=%d%s%s%s)" % (
            self.site.short(), self.direction, self.rank, self.prefix_len, loop, forced, sig)


class Plan(NamedTuple):
    attempts: List[Attempt]
    # Targets dropped because their prefix exceeded max_prefix.  Reported, never
    # silently discarded -- a hidden cap reads as "we tried everything".
    skipped_long_prefix: int
    # Distinct sites represented in attempts.
    sites: int
    # For each target this seed reaches only beyond max_prefix, its shallowest
    # occurrence.  Always listed, so the run can say which targets a trace
    # holds; with deep_once the driver gives such a target one try (one solve,
    # one run) when nothing within the limit has attempted it.
    deep: Tuple[Attempt, ...] = ()


def _var_offset(name: str) -> Optional[int]:
    m = re.match(r'\*\*value_0_(0x[0-9a-f]+)_', name)
    return int(m.group(1), 16) if m else None


def _sig_short(sig: Optional[frozenset]) -> str:
    """'0x6..0x9/4' style summary of a byte signature for the log."""
    if not sig:
        return "-"
    offs = sorted(o for o in (_var_offset(v) for v in sig) if o is not None)
    if not offs:
        return "%d vars" % len(sig)
    if len(offs) == 1:
        return hex(offs[0])
    return "%s..%s/%d" % (hex(offs[0]), hex(offs[-1]), len(offs))


def signatures_from_calcs(calcs_path: str) -> Dict[Tuple[int, int], frozenset]:
    """Byte signatures of a trace's branch records, keyed (record id, k-th
    occurrence of that id), straight from the calcs JSON text.

    Each record's condition is a node name in the SMT dictionary; the leaves
    are collected with a memoized walk over the define-fun strings, so a
    216-iteration prefixcmp chain costs one pass over its shared sub-DAG.
    Going through the Constraint objects instead would parse every expression
    into Z3 (lazily, per access): 500 s for one download-refs seed.
    """
    import json
    with open_maybe_gzip(calcs_path) as f:
        d = json.load(f)
    defs: Dict[str, str] = {}
    for entry in d.get('z3_dictionary', ()):
        m = re.match(r'\(define-fun (\S+) \(\) (.*)$', entry, re.S)
        if m:
            defs[m.group(1)] = m.group(2)
    node_re = re.compile(r'node_\d+')
    leaf_re = re.compile(r'\*\*value_0_0x[0-9a-f]+_0x[0-9a-f]+_[a-z]+')
    memo: Dict[str, frozenset] = {}

    def leaves(root: str) -> frozenset:
        if root in memo:
            return memo[root]
        stack = [root]
        while stack:
            n = stack[-1]
            if n in memo:
                stack.pop()
                continue
            body = defs.get(n, '')
            kids = [k for k in set(node_re.findall(body)) if k != n]
            pending = [k for k in kids if k not in memo]
            if pending:
                stack.extend(pending)
                continue
            acc = set(leaf_re.findall(body))
            for k in kids:
                acc |= memo[k]
            memo[n] = frozenset(acc)
            stack.pop()
        return memo[root]

    out: Dict[Tuple[int, int], frozenset] = {}
    seen: Dict[int, int] = defaultdict(int)
    for r in d.get('extra', ()):
        if 'result' not in r or 'id' not in r or r.get('type') == 'direction':
            continue
        rid = int(r['id'])
        k = seen[rid]
        seen[rid] = k + 1
        sig = leaves(str(r.get('expression', '')))
        if sig:
            out[(rid, k)] = sig
    return out


def _wanted_directions(c: Constraint, coverage: SiteCoverage, site: Site) -> Set:
    """Which directions of *c*'s site are worth targeting from this occurrence.

    For a boolean branch that is the direction it did not take here.  For a
    switch it is every arm still missing -- all arms are independent targets
    reachable from the same occurrence.
    """
    if isinstance(c, SwitchConstraint):
        kind_all = all_directions('switch', tuple(c.cases))
        took = c.value if c.value in c.cases else None
        return {d for d in kind_all if d != took} & coverage.missing(site)
    return {not c.runtime_boolean_value()} & coverage.missing(site)


def _dstr(d) -> str:
    return 'default' if d is None else str(d).lower() if isinstance(d, bool) else str(d)


def plan_seed(constraints: Sequence[Constraint],
              coverage: SiteCoverage,
              seed_file: str,
              max_instances_per_site: int = 3,
              max_prefix: Optional[int] = None,
              priority: Optional[Dict] = None,
              max_instances_scored: Optional[int] = None,
              scored_first: bool = False,
              ignore_site_regex: Optional[str] = None,
              include_site_regex: Optional[str] = None,
              byte_signatures: bool = False,
              max_signatures_per_site: int = 2,
              signatures: Optional[Dict[Tuple[int, int], frozenset]] = None,
              top_down: bool = False,
              targets: Optional[Set[Tuple[int, object]]] = None,
              contexts: Optional[Dict[str, Sequence[str]]] = None,
              functions: Optional[Dict[str, str]] = None,
              ) -> Plan:
    """Build the ordered attempt list for one seed.

    Ordering is breadth-first over occurrence rank: every site's shallowest
    instance is attempted before any site's second instance.  That way a round
    spends its budget getting one cheap solve per branch rather than grinding
    escalations on whichever site happened to come first.

    *priority* optionally maps Target -> unlock score (see presume.py).  It
    reorders within a rank only: a target that opens presumed-tainted code is
    attempted before one that opens nothing.  Nothing is dropped, so with an
    unbounded budget the plan is the same set of attempts in a different order;
    it changes the outcome only when the budget runs out first.

    *max_instances_scored* raises the escalation ceiling for scored targets
    alone.  Ordering is inert when the loop fails for reasons unrelated to
    which target it picked -- a deeper loop instance is a different path
    prefix, and that is the lever that actually moves such a target.

    *scored_first* lets a scored target's deeper instances outrank everything
    else's shallowest.  Without it the rank-major order swallows the whole
    budget at rank 0 -- measured on binn, 348 of 358 attempts in a 400-attempt
    run never left rank 0 -- so a raised escalation ceiling is never reached.

    *byte_signatures* (with *signatures* from signatures_from_calcs) adds a
    second notion of "missing", scoped to this seed:
    a direction is also wanted at an occurrence whose condition reads a set of
    input bytes over which this seed never took that direction, even when the
    direction is covered elsewhere.  Coverage is per site, so a digit-class
    test in a number parser looks covered after the first few characters and
    the occurrence on the character that blocks a later target is never
    attempted.  Such attempts carry ``sig``; one per distinct byte set, the
    shallowest first, at most *max_signatures_per_site* per (site, direction).
    The coverage claim is unchanged -- signatures only steer the budget.

    *targets*, when given, is the whole scope: only (site.inst, direction)
    pairs in it are planned (driver target_file).

    *contexts* ('inst:direction' -> allowed paths) restricts a target to the
    occurrences entered by one of those paths; *functions* (inst -> function
    name) is what "another function" means.  A target without an entry is
    unrestricted.

    *top_down* orders by trace index instead: the shallowest target first,
    across sites, ranks and scores.  See the sort below.
    """
    # (site, direction) -> ascending list of trace indices where it is targetable
    by_target: Dict[Tuple[Site, object], List[int]] = defaultdict(list)
    # (site, direction) -> ordered {signature: first index} for signature-only
    # targets: direction covered globally, never taken over these bytes here.
    by_sig: Dict[Tuple[Site, object], Dict[frozenset, int]] = defaultdict(dict)
    sig_of: Dict[int, Optional[frozenset]] = {}
    observed: Set[Tuple[Site, object, frozenset]] = set()
    if byte_signatures and signatures:
        nth: Dict[int, int] = defaultdict(int)
        for i, c in enumerate(constraints):
            site = coverage.guid_to_site.get(c.guid)
            k = nth[c.guid]
            nth[c.guid] = k + 1
            if site is None or isinstance(c, SwitchConstraint):
                continue
            sig = signatures.get((c.guid, k))
            sig_of[i] = sig
            if sig is not None:
                observed.add((site, c.runtime_boolean_value(), sig))
    # Sites outside the coverage scope (the measurement's ignore regex, e.g.
    # hash backends) are never attempted: their formulas run through the hash.
    ignore = re.compile(ignore_site_regex) if ignore_site_regex else None
    # And only sites inside the study scope are attempted, when one is given
    # (the files the experiment is about, e.g. transports/ and indexer.c).
    include = re.compile(include_site_regex) if include_site_regex else None

    # Path restriction (driver target file "contexts"): an occurrence's path is
    # the last constraint ('inst:direction') in another function before it.
    entry_of: Dict[int, str] = {}
    if contexts is not None:
        fns = functions or {}
        cur_fn = None
        last = '-'
        entry: Dict[str, str] = {}
        for i, c in enumerate(constraints):
            site = coverage.guid_to_site.get(c.guid)
            if site is None:
                continue
            fn = fns.get(str(site.inst)) or 'file:' + os.path.basename(site.path)
            if fn != cur_fn:
                entry[fn] = last
                cur_fn = fn
            entry_of[i] = entry[fn]
            if isinstance(c, SwitchConstraint):
                took = c.value if c.value in c.cases else None
            else:
                took = c.runtime_boolean_value()
            last = '%d:%s' % (site.inst, _dstr(took))

    for i, c in enumerate(constraints):
        site = coverage.guid_to_site.get(c.guid)
        if site is None or (ignore and ignore.search(site.path)) \
                or (include and not include.search(site.path)):
            # The guid was not in any scan we have merged.  Can happen if the
            # calcs file and the Z3 load disagree; skip rather than guess.
            continue
        wanted = _wanted_directions(c, coverage, site)
        for direction in wanted:
            if targets is not None and (site.inst, direction) not in targets:
                continue
            if contexts is not None:
                allowed = contexts.get('%d:%s' % (site.inst, _dstr(direction)))
                if allowed is not None and entry_of.get(i, '-') not in allowed:
                    continue
            if coverage.was_attempted(seed_file, site, direction, i):
                continue
            by_target[(site, direction)].append(i)
        if byte_signatures and not isinstance(c, SwitchConstraint):
            sig = sig_of.get(i)
            direction = not c.runtime_boolean_value()
            if (sig is not None and direction not in wanted
                    and (site, direction, sig) not in observed
                    and not coverage.was_attempted(seed_file, site, direction, i)):
                by_sig[(site, direction)].setdefault(sig, i)

    skipped = 0
    ranked: List[Attempt] = []
    deep: List[Attempt] = []
    for (site, direction), sigs in by_sig.items():
        for rank, (sig, index) in enumerate(list(sigs.items())[:max_signatures_per_site]):
            if max_prefix is not None and index > max_prefix:
                skipped += 1
                continue
            ranked.append(Attempt(index=index, site=site, direction=direction,
                                  rank=rank, occurrences=len(sigs),
                                  prefix_len=index, sig=sig))
    for (site, direction), indices in by_target.items():
        occurrences = len(indices)
        cap = max_instances_per_site
        if max_instances_scored and priority and priority.get(Target(site, direction), 0):
            cap = max(cap, max_instances_scored)
        if max_prefix is not None and indices[0] > max_prefix:
            deep.append(Attempt(index=indices[0], site=site, direction=direction,
                                rank=0, occurrences=occurrences, prefix_len=indices[0]))
        for rank, index in enumerate(indices[:cap]):
            if max_prefix is not None and index > max_prefix:
                skipped += 1
                continue
            ranked.append(Attempt(index=index, site=site, direction=direction,
                                  rank=rank, occurrences=occurrences,
                                  prefix_len=index))

    # Breadth-first over rank, then highest unlock score, then cheapest prefix.
    def _score(a: Attempt) -> int:
        if not priority:
            return 0
        return priority.get(Target(a.site, a.direction), 0)

    if top_down:
        # Shallowest target first, whatever its rank or score.  Every
        # constraint before the target is a place the rerun can diverge and
        # the repair must pin with another run, so for a coverage objective
        # the cheapest attempt on a seed is the one with the least above it.
        ranked.sort(key=lambda a: (a.prefix_len, a.rank, -_score(a)))
    elif scored_first:
        ranked.sort(key=lambda a: (-_score(a), a.rank, a.prefix_len))
    else:
        ranked.sort(key=lambda a: (a.rank, -_score(a), a.prefix_len))
    deep.sort(key=lambda a: a.prefix_len)
    return Plan(attempts=ranked,
                skipped_long_prefix=skipped,
                sites=len({a.site for a in ranked}),
                deep=tuple(deep))


def drop_escalations(plan: Plan, site: Site, direction,
                     sig: Optional[frozenset] = None) -> Plan:
    """Remove the remaining deeper instances of a target that just got solved.

    Once any occurrence of (site, direction) is satisfied the branch is covered;
    escalating to iteration 2 would burn solver time for no coverage.  A solved
    signature attempt drops only its own signature: the other byte sets of the
    same site are still unexplored in this seed.
    """
    def _drop(a: Attempt) -> bool:
        if a.site != site or a.direction != direction:
            return False
        return a.sig == sig if sig is not None else a.sig is None
    kept = [a for a in plan.attempts if not _drop(a)]
    return plan._replace(attempts=kept, sites=len({a.site for a in kept}))
