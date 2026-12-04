"""Site-keyed coverage state and the uncovered-branch worklist."""
import threading

from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from experiments.coverage_driver.sites import (
    CalcsScan, Site, all_directions,
)


class Target(NamedTuple):
    """One (site, direction) pair we would like an input for."""
    site: Site
    direction: object

    def short(self) -> str:
        return "%s => %s" % (self.site.short(), self.direction)


# Why a target stopped being pursued.  Recorded per (site, direction) so the
# final report can distinguish "no input exists" from "we ran out of budget".
OUTCOME_SOLVED = 'solved'
OUTCOME_UNSAT = 'unsat'            # Z3 answered unsat (never 'unknown' -- a
                                   # timeout is OUTCOME_TIMEOUT, not a proof)
OUTCOME_DIVERGED = 'diverged'      # solver produced an input, but the re-run took
                                   # a different path and never reached the branch.
                                   # NOT evidence of unsatisfiability.
OUTCOME_TIMEOUT = 'timeout'        # the instrumented run timed out
OUTCOME_ERROR = 'error'
OUTCOME_PENDING = 'pending'


class SiteCoverage:
    """Which directions of which branch sites the corpus has actually taken.

    Thread-safe: the driver scans seeds in parallel.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.covered: Dict[Site, Set] = {}
        self.kind: Dict[Site, str] = {}
        self.cases: Dict[Site, Tuple] = {}
        self.occurrences: Dict[Site, int] = {}
        # guid -> site, accumulated across every seed scanned so far.  Used by
        # the scheduler to map Constraint objects onto sites.
        self.guid_to_site: Dict[str, Site] = {}
        # (seed_file, site, direction, trace index) already attempted -- do not
        # re-solve.  The trace index is part of the key on purpose: two
        # occurrences of the same branch inside a loop are different path
        # prefixes and therefore genuinely different solves.  Keying without it
        # silently defeats the escalation this scheduler exists to do.
        self.attempted: Set[Tuple[str, Site, object, Optional[int]]] = set()
        # (site, direction) -> outcome of the last attempt
        self.outcome: Dict[Target, str] = {}
        # (site, direction) -> seeds from which the solver returned unsat
        self.unsat_from: Dict[Target, Set[str]] = {}
        # (site, direction) -> seed -> the prefix pins that each contradict
        # the target alone on that seed's path (BranchFlipResult.shadowed_by).
        self.unsat_shadow: Dict[Target, Dict[str, list]] = {}

    def merge(self, scan: CalcsScan) -> int:
        """Fold one seed's scan into the coverage state.

        Returns the number of (site, direction) pairs this scan covered that
        nothing had covered before -- the only progress metric that matters
        for a coverage objective.
        """
        with self._lock:
            newly = 0
            self.guid_to_site.update(scan.guid_to_site)
            for site, dirs in scan.site_directions.items():
                self.kind.setdefault(site, scan.site_kind.get(site, 'bool'))
                self.cases.setdefault(site, scan.site_cases.get(site, ()))
                # Keep the largest occurrence count seen for this site: it is a
                # proxy for "how deep does this loop go".
                prev = self.occurrences.get(site, 0)
                self.occurrences[site] = max(prev, scan.site_occurrences.get(site, 0))
                have = self.covered.setdefault(site, set())
                for d in dirs:
                    if d not in have:
                        have.add(d)
                        newly += 1
                        self.outcome[Target(site, d)] = OUTCOME_SOLVED
            return newly

    def missing(self, site: Site) -> Set:
        """Directions of *site* that no input has taken yet."""
        with self._lock:
            return self._missing_locked(site)

    def _missing_locked(self, site: Site) -> Set:
        kind = self.kind.get(site, 'bool')
        return all_directions(kind, self.cases.get(site, ())) - self.covered.get(site, set())

    def is_covered(self, site: Site, direction) -> bool:
        with self._lock:
            return direction in self.covered.get(site, set())

    def uncovered(self) -> List[Target]:
        """Every (site, direction) still wanted, worst-covered sites first.

        Sites with a single missing direction are listed before switch sites
        missing many arms, so cheap wins land early and the round's progress
        signal is not dominated by one expensive switch.
        """
        with self._lock:
            out: List[Target] = []
            for site in self.covered:
                for d in sorted(self._missing_locked(site), key=lambda x: (x is None, str(x))):
                    out.append(Target(site, d))
        return sorted(out, key=lambda t: (len(self.covered.get(t.site, ())), t.site.line))

    def mark_attempted(self, seed_file: str, site: Site, direction,
                       index: Optional[int] = None) -> bool:
        """Record an attempt.  Returns False if this exact attempt was already made."""
        with self._lock:
            key = (seed_file, site, direction, index)
            if key in self.attempted:
                return False
            self.attempted.add(key)
            self.outcome.setdefault(Target(site, direction), OUTCOME_PENDING)
            return True

    def was_attempted(self, seed_file: str, site: Site, direction,
                      index: Optional[int] = None) -> bool:
        with self._lock:
            return (seed_file, site, direction, index) in self.attempted

    def record_outcome(self, site: Site, direction, outcome: str,
                       seed_file: Optional[str] = None,
                       shadowed_by: Optional[list] = None) -> None:
        target = Target(site, direction)
        with self._lock:
            # Never downgrade a solved target.
            if self.outcome.get(target) == OUTCOME_SOLVED:
                return
            self.outcome[target] = outcome
            if outcome == OUTCOME_UNSAT and seed_file is not None:
                self.unsat_from.setdefault(target, set()).add(seed_file)
                if shadowed_by is not None:
                    self.unsat_shadow.setdefault(target, {})[seed_file] = shadowed_by

    def stats(self) -> Dict[str, int]:
        with self._lock:
            sites = len(self.covered)
            dirs_covered = sum(len(v) for v in self.covered.values())
            dirs_total = sum(len(all_directions(self.kind.get(s, 'bool'), self.cases.get(s, ())))
                             for s in self.covered)
            loopy = sum(1 for s, n in self.occurrences.items() if n >= 10)
        return {
            'sites': sites,
            'directions_covered': dirs_covered,
            'directions_total': dirs_total,
            'directions_missing': dirs_total - dirs_covered,
            'loop_sites': loopy,
        }
