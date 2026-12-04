"""Saturation certificate: how confident are we that every *potentially tainted*
branch has been hit?

This cannot be a proof, and the report never claims to be one.  What it can do
is make the uncertainty explicit and small, by partitioning every branch in the
target into four classes using two independent sources of truth:

  llvm-cov  -- every branch site the compiler emitted, with per-direction hit
               counts.  This is the *denominator*: it knows about branches no
               execution ever reached.
  .calcs    -- every branch site DFSan observed with a tainted condition.  This
               is the *tainted set*, but only for paths some input reached.

Intersecting them:

  TAINTED_COVERED    in calcs, every direction taken            -- done
  TAINTED_UNSAT      in calcs, direction missing, solver unsat  -- provably dead
                                                                  along this prefix
  TAINTED_OPEN       in calcs, direction missing, not resolved  -- WORK REMAINS
  REACHED_TAINT_UNKNOWN
                     llvm-cov executed it, never appeared in a  -- UNKNOWN taint
                     calcs trace                                  status
  NEVER_REACHED      llvm-cov shows zero hits either way        -- UNKNOWN taint
                                                                  status

The confidence claim the driver is allowed to make is:

    "every branch we have ever observed to be tainted is covered or proven
     unsatisfiable"  <=>  TAINTED_OPEN, TAINTED_TIMEOUT and TAINTED_DIVERGED
                          are all empty
(a timeout or a divergence is an unresolved site, not a proof, so any of them
withholds the claim)

and the honest caveat that must always accompany it is the size of the two
unknown-taint classes -- NEVER_REACHED and REACHED_TAINT_UNKNOWN -- branches
whose taint status we cannot establish either way.  Driving them toward zero is
what makes the claim strong; it is not something the concolic loop can do by
itself, because a branch that is never reached never produces a constraint to
flip.

Why absence from `.calcs` is not evidence of untaintedness
----------------------------------------------------------
REACHED_TAINT_UNKNOWN was previously called REACHED_UNTAINTED and described as
"structurally untainted" -- "we executed it, the input does not control it".
That was unsound, and this is the residual class, so it absorbed everything the
join could not explain.

The two sources are not the same program.  llvm-cov counts come from the
*coverage* build; `.calcs` records come from the *dfsan* build.  Those are
separate binaries (see an app's `coverage/` and `o0dfsan/` trees).  A seed that
both binaries run to completion can still take different paths through them --
instrumentation, address layout, environment and uninitialized state all differ
-- so "reached in the coverage binary" says nothing about whether the dfsan
binary reached it.

Even within one binary, a site is absent from `.calcs` for three reasons the
trace cannot tell apart:

  1. reached, and the condition's dynamic taint label was zero --
     `dfsan_log_branch` returns immediately `if (!label)`;
  2. not reached on that run at all;
  3. never instrumented -- the DFSan pass emits no logging call when the
     condition's shadow is statically zero, so no record can ever exist.

Only (1) is untaintedness.  Reporting all three as input-independence overstates
what is known.

Restoring the distinction needs a DFSan-side reach signal: an unconditional
visited bit, or a build carrying both instrumentations (an app's `covdfsan`
tree) so reach and taint come from one execution.  Until then this class is
REACHED_TAINT_UNKNOWN and is counted with NEVER_REACHED in the caveat.

Case labels and the switch they belong to
-----------------------------------------
The two sources disagree about where a `switch` lives.  llvm-cov emits one
branch region per `case` **label**, at the label's own line and column; DFSan
records a single constraint for the switch **statement**.  Those coordinates
never coincide, so a naive (line, col) join files every case label as
`REACHED_TAINT_UNKNOWN` -- no DFSan evidence at all -- which is exactly
backwards for an input-dispatched switch, where the enclosing switch *was*
observed tainted.  Measured on binn.c: 221
of 661 branch sites are case labels, and 107 of those sit under a switch DFSan
*did* observe tainted (103 recorded as switches, 4 collapsed to a boolean by a
jump-table lowering).  All 107 were misfiled, roughly doubling the share of the
file the certificate can speak about at all: 71 sites -> 178, 11% -> 27%.

`build` therefore joins case labels onto their enclosing switch, using the
brace-depth scan in `presume.parse_structure`.  A label under an
observed-tainted switch inherits that taint: its coverage still comes from
llvm-cov's own counts for the label -- which are more precise than the
switch-level arm set, and know about arms the instrumentation never reported --
but it is classified as tainted rather than untainted.

Inheritance is structural, not a second observation, and the summary reports
the inherited count separately so the claim can be read either way.  It is also
deliberately imprecise in the safe direction: we do not map a label back to its
integer case value (the labels are macros, and the arm order in the .calcs
record is LLVM's, not the source's), so an inherited label that is not fully
covered is called `TAINTED_OPEN` unless *every* missing arm of its switch came
back unsat.  Erring toward "open" costs solver time; erring toward "unsat"
would silently declare live code dead.

Passive certification
---------------------
Any corpus with `.calcs` files can be certified without re-running the driver:
`assemble_coverage` rebuilds the observed-taint state from the traces alone
(the same scan/merge path the driver uses), and running this module as a
command certifies it against llvm-cov's inventory.  With no solver outcomes,
the only classes that can appear are TAINTED_COVERED, TAINTED_OPEN,
REACHED_TAINT_UNKNOWN and NEVER_REACHED -- a trace records what was observed,
not what a solver proved, so no UNSAT/TIMEOUT/DIVERGED claim is ever made
passively.  A driver run's verdicts can be saved with `save_outcomes` (the
driver CLI's --save-outcomes) and supplied to a later passive pass, which
restores exactly those three evidence-bearing classes and nothing else.
"""
import argparse
import json
import os
import re
import subprocess
import sys

if __name__ == '__main__':      # running as a script, not an import
    sys.path.insert(0, os.path.abspath(
        os.path.join(os.path.dirname(__file__), '..', '..')))

from collections import defaultdict
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from experiments.coverage_driver import presume as presume_mod
from util.paths import LLVM_COV
from experiments.coverage_driver.sites import Site, scan_calcs
from experiments.coverage_driver.worklist import (
    OUTCOME_DIVERGED, OUTCOME_SOLVED, OUTCOME_TIMEOUT, OUTCOME_UNSAT,
    SiteCoverage, Target,
)

TAINTED_COVERED = 'tainted_covered'
TAINTED_UNSAT = 'tainted_unsat'
TAINTED_OPEN = 'tainted_open'
TAINTED_TIMEOUT = 'tainted_timeout'
TAINTED_DIVERGED = 'tainted_diverged'
# Renamed from REACHED_UNTAINTED: absence from a .calcs trace is not evidence
# that the condition is input-independent.  See the module docstring.  The old
# name is deliberately not kept as an alias, so that a stale reader fails loudly
# rather than silently reading "unknown" as "untainted".
REACHED_TAINT_UNKNOWN = 'reached_taint_unknown'
NEVER_REACHED = 'never_reached'

_BRANCH_RE = re.compile(
    r'Branch \((\d+):(\d+)\): \[True: ([\dkMG\.]+), False: ([\dkMG\.]+)\]')


def _parse_count(text: str) -> int:
    """llvm-cov abbreviates large counts as 1.2k / 3.4M."""
    text = text.strip()
    mult = {'k': 1000, 'M': 1000000, 'G': 1000000000}
    if text and text[-1] in mult:
        return int(float(text[:-1]) * mult[text[-1]])
    return int(float(text))


class CovBranch(NamedTuple):
    line: int
    col: int
    true_count: int
    false_count: int
    # End column of the branch region from `llvm-cov export` (exclusive); 0 when
    # unknown, in which case the record is matched at `col` alone.
    col_end: int = 0

    @property
    def reached(self) -> bool:
        return (self.true_count + self.false_count) > 0

    def holds(self, col: int) -> bool:
        """Whether a DFSan position on this line belongs to this region.

        llvm-cov keys an operand by the start of its expression, DFSan by the
        comparison's operator token (after dfsan_parse's getConditionDebugLoc),
        so they agree only by accident; the join is containment in
        [col, col_end).  A zero-width region (switch cases, asserts) is the
        point `col`.
        """
        return self.col <= col < max(self.col_end, self.col + 1)


def llvm_cov_branches(binary: str, profdata: str, source: str,
                      llvm_cov: str = LLVM_COV) -> List[CovBranch]:
    """Every branch site llvm-cov knows about in *source*, with hit counts.

    Note this is the compiler's branch inventory, which is what makes it usable
    as a denominator: it lists branches no input ever reached.
    """
    proc = subprocess.run(
        [llvm_cov, 'show', binary, '-instr-profile=' + profdata,
         '-show-branches=count', source],
        capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError("llvm-cov show failed: %s" % proc.stderr.strip()[:400])

    ends = _branch_ends(binary, profdata, source, llvm_cov)
    out: List[CovBranch] = []
    for m in _BRANCH_RE.finditer(proc.stdout):
        line, col = int(m.group(1)), int(m.group(2))
        out.append(CovBranch(line=line, col=col,
                             true_count=_parse_count(m.group(3)),
                             false_count=_parse_count(m.group(4)),
                             col_end=ends.get((line, col), 0)))
    return out


def _branch_ends(binary: str, profdata: str, source: str,
                 llvm_cov: str) -> Dict[Tuple[int, int], int]:
    """(line, colStart) -> colEnd for *source*'s branch regions, from
    `llvm-cov export` (`show` prints only the start column).  Macro expansions
    nest under `expansions`; their branches are keyed at the expansion site.
    Empty on any failure, which degrades the join to exact columns."""
    try:
        # Restricted to *source*: the unfiltered export of a large target
        # takes tens of GB (see afl_arm.run_export).
        proc = subprocess.run([llvm_cov, 'export', binary, '-instr-profile=' + profdata,
                               source],
                              capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return {}
        base = os.path.basename(source)
        ends: Dict[Tuple[int, int], int] = {}

        def walk(node, at=None):
            for b in node.get('branches', []):
                key = (at[0], at[1]) if at else (b[0], b[1])
                end = at[2] if at else b[3]
                ends.setdefault(key, end)
            for e in node.get('expansions', []):
                sr = e.get('source_region')
                walk(e, (sr[0], sr[1], sr[3]) if sr and at is None else at)

        for f in json.loads(proc.stdout)['data'][0]['files']:
            if os.path.basename(f['filename']) == base:
                walk(f)
        return ends
    except Exception:
        return {}


class Certificate(NamedTuple):
    by_class: Dict[str, List]
    counts: Dict[str, int]
    # True only when nothing tainted is left open.
    tainted_saturated: bool
    # The honest caveat: branches whose taint status is unknown -- both those
    # never executed and those executed per llvm-cov with no DFSan evidence.
    unknown_taint: int
    source: str
    # Of the tainted classes, how many are case labels that inherited their
    # taint from an enclosing switch rather than being observed directly.
    inherited: int = 0
    # Of those, labels whose switch DFSan recorded as a single boolean because
    # it was lowered to a jump table -- input-selected, but no arm-level facts.
    inherited_collapsed: int = 0
    # Regions llvm-cov placed on a `switch` statement line: the implicit default
    # arm.  Arm-precise, unlike the labels above.
    implicit_default: int = 0
    # Case labels seen in this file at all, for context on the line above.
    case_labels: int = 0

    def summary(self) -> str:
        c = self.counts
        total = sum(c.values())
        lines = [
            "Saturation certificate for %s" % os.path.basename(self.source),
            "  branch sites (llvm-cov denominator) : %d" % total,
            "",
            "  TAINTED_COVERED       %5d   observed tainted, every direction taken" % c[TAINTED_COVERED],
            "  TAINTED_UNSAT         %5d   observed tainted, solver proved no input flips it" % c[TAINTED_UNSAT],
            "  TAINTED_TIMEOUT       %5d   observed tainted, solver/run gave up -- NOT proven" % c[TAINTED_TIMEOUT],
            "  TAINTED_DIVERGED      %5d   solver answered, the input took another path -- NOT proven" % c[TAINTED_DIVERGED],
            "  TAINTED_OPEN          %5d   observed tainted, still unresolved" % c[TAINTED_OPEN],
            "  REACHED_TAINT_UNKNOWN %5d   executed per llvm-cov, no DFSan evidence -- taint UNKNOWN" % c[REACHED_TAINT_UNKNOWN],
            "  NEVER_REACHED         %5d   never executed -- taint status UNKNOWN" % c[NEVER_REACHED],
            "",
        ]
        if self.case_labels:
            lines.append("  of the tainted classes, %d of %d case label(s) inherited their taint"
                         % (self.inherited, self.case_labels))
            lines.append("  from an enclosing switch DFSan observed tainted (structural join, "
                         "not a second observation).")
            if self.inherited_collapsed:
                lines.append("  %d of those sit under a switch lowered to a jump table: "
                             "input-selected, but the" % self.inherited_collapsed)
                lines.append("  lowering left no per-arm comparison, so they are never reported "
                             "unsat.")
            if self.implicit_default:
                lines.append("  a further %d region(s) on a switch statement line are that "
                             "switch's implicit default" % self.implicit_default)
                lines.append("  arm, which is arm-precise: those carry their own solver "
                             "outcome.")
            lines.append("")
        if self.tainted_saturated:
            lines.append("  CLAIM: every branch observed tainted is covered or proven unsat.")
        else:
            lines.append("  CLAIM WITHHELD: %d open, %d timed out, %d diverged -- "
                         "unresolved tainted branch sites."
                         % (c[TAINTED_OPEN], c[TAINTED_TIMEOUT], c[TAINTED_DIVERGED]))
        if c[TAINTED_DIVERGED]:
            lines.append("  CAVEAT: %d diverged. The solver produced an assignment whose run "
                         "missed the branch;" % c[TAINTED_DIVERGED])
            lines.append("          that is a search failure, not evidence that no input exists.")
        if c[TAINTED_TIMEOUT]:
            lines.append("  CAVEAT: %d timed out. Unsat was never established for these; "
                         "they are unresolved, not dead." % c[TAINTED_TIMEOUT])
        if self.inherited:
            lines.append("  CAVEAT: %d site(s) inherited taint from their switch. Coverage for "
                         "those is llvm-cov's," % self.inherited)
            lines.append("          but an uncovered one is reported open rather than attributed "
                         "to a specific arm.")
        if c[REACHED_TAINT_UNKNOWN]:
            lines.append("  CAVEAT: %d branch(es) llvm-cov executed never appeared in a DFSan "
                         "trace. That is NOT" % c[REACHED_TAINT_UNKNOWN])
            lines.append("          evidence they are input-independent. The two counts come "
                         "from different binaries,")
            lines.append("          and within one binary a clean condition, an unreached "
                         "branch and an uninstrumented")
            lines.append("          one are indistinguishable from the trace. Taint status: "
                         "unknown.")
        lines.append("  CAVEAT: %d branch(es) were never executed. A branch that is never "
                     "reached never yields a constraint," % c[NEVER_REACHED])
        lines.append("          so the loop cannot rule them in or out. Shrinking this set "
                     "is a harness/seed question,")
        lines.append("          not a solver one.")
        lines.append("  Taint status is UNKNOWN for %d of %d site(s)."
                     % (self.unknown_taint, total))
        return "\n".join(lines)


def _classify_default(coverage: SiteCoverage, switch_site: Site, kind: str,
                      br: CovBranch) -> str:
    """Class for the region llvm-cov puts on a `switch` statement line.

    That region is the *implicit default* arm, emitted exactly when the source
    has no explicit `default:` label -- measured on binn.c, all 39 switches
    split cleanly: the 10 without a `default:` carry a region on the switch
    line, the 29 with one do not.  Its column points at the scrutinee, so it
    never joins DFSan's record (which points at the `switch` keyword).

    Unlike a case label this is arm-precise -- it is the `None` direction --
    so the outcome of that specific target can be reported, `unsat` included.
    """
    if br.true_count > 0 and br.false_count > 0:
        return TAINTED_COVERED
    if kind != 'switch' or None not in coverage.missing(switch_site):
        return TAINTED_OPEN
    return {OUTCOME_UNSAT: TAINTED_UNSAT,
            OUTCOME_TIMEOUT: TAINTED_TIMEOUT,
            OUTCOME_DIVERGED: TAINTED_DIVERGED,
            }.get(coverage.outcome.get(Target(switch_site, None)), TAINTED_OPEN)


def _classify_arm(coverage: SiteCoverage, switch_site: Site, kind: str,
                  br: CovBranch) -> str:
    """Class for a case label that inherited taint from *switch_site*.

    Coverage comes from llvm-cov's counts for the label itself, not from the
    switch's arm set: llvm-cov knows about arms the instrumentation never
    reported.

    *kind* is what DFSan recorded at the switch line.  `'bool'` means the
    switch was lowered to a jump table -- one range check deciding in-table vs
    default, no per-arm comparison anywhere -- so the input demonstrably
    selects the arm but no arm-level evidence exists.  Such a label is never
    called unsat; the most we can say is covered or open.

    Even for a real switch record the label is not mapped back to its integer
    case value (see the module docstring), so `unsat` is claimed only when
    every missing arm of the whole switch was proven unsat, which makes the
    claim true of whichever arm this is.  Everything else is open.
    """
    if br.true_count > 0 and br.false_count > 0:
        return TAINTED_COVERED
    if kind != 'switch':
        return TAINTED_OPEN
    missing = coverage.missing(switch_site)
    if missing:
        outcomes = {coverage.outcome.get(Target(switch_site, d)) for d in missing}
        if outcomes <= {OUTCOME_UNSAT}:
            return TAINTED_UNSAT
    return TAINTED_OPEN


def build(coverage: SiteCoverage,
          binary: str,
          profdata: str,
          source: str,
          llvm_cov: str = LLVM_COV,
          structure=None,
          inherit_switch_taint: bool = True) -> Certificate:
    """Cross-reference the driver's site coverage against llvm-cov's inventory.

    *structure* is a `presume.Structure` for *source*; it is parsed here if not
    supplied.  It exists only to join case labels onto their switch (see the
    module docstring).  Pass `inherit_switch_taint=False` for the strict
    observed-taint-only partition.
    """
    branches = llvm_cov_branches(binary, profdata, source, llvm_cov)

    # The driver's sites carry absolute build paths; llvm-cov is queried per
    # source file, so match on (line, col) within that file.
    tainted_by_linecol: Dict[Tuple[int, int], Site] = {}
    tainted_by_line: Dict[int, List[Site]] = defaultdict(list)
    for site in coverage.covered:
        if os.path.basename(site.path) == os.path.basename(source):
            tainted_by_linecol[(site.line, site.col)] = site
            tainted_by_line[site.line].append(site)

    def site_for(br: CovBranch) -> Optional[Site]:
        """The tainted site inside this branch's column range: an exact start
        column first, else the one contained in [col, col_end) (CovBranch.holds)."""
        exact = tainted_by_linecol.get((br.line, br.col))
        if exact is not None:
            return exact
        hits = [s for s in tainted_by_line.get(br.line, ()) if br.holds(s.col)]
        return hits[0] if hits else None

    # Case label line -> the tainted switch site that dispatches to it.
    case_to_switch: Dict[int, int] = {}
    dispatch_by_line: Dict[int, Tuple[Site, str]] = {}
    if inherit_switch_taint:
        try:
            if structure is None:
                structure = presume_mod.parse_structure(source)
            case_to_switch = structure.case_to_switch
            base = os.path.basename(source)
            for site, kind in coverage.kind.items():
                if os.path.basename(site.path) != base:
                    continue
                # A real switch record wins over a bool one on the same line:
                # the bool is the jump-table range check, and carries strictly
                # less information than the arm list.
                prev = dispatch_by_line.get(site.line)
                if prev is None or (prev[1] != 'switch' and kind == 'switch'):
                    dispatch_by_line[site.line] = (site, kind)
        except Exception:
            # A parse failure must not cost us the certificate; degrade to the
            # strict (line, col) partition, which is what this always was.
            case_to_switch, dispatch_by_line = {}, {}

    switch_stmt_lines = set(case_to_switch.values())

    by_class: Dict[str, List] = defaultdict(list)
    inherited = 0
    inherited_collapsed = 0
    implicit_default = 0
    case_labels = 0

    for br in branches:
        if br.line in case_to_switch:
            case_labels += 1
        site = site_for(br)
        if site is None:
            if br.line in switch_stmt_lines and br.line not in case_to_switch:
                dispatch = dispatch_by_line.get(br.line)
                if dispatch is not None:
                    implicit_default += 1
                    by_class[_classify_default(coverage, dispatch[0], dispatch[1], br)
                             ].append(Site(source, br.line, br.col))
                    continue
            dispatch = dispatch_by_line.get(case_to_switch.get(br.line, -1))
            if dispatch is not None:
                switch_site, kind = dispatch
                inherited += 1
                if kind != 'switch':
                    inherited_collapsed += 1
                by_class[_classify_arm(coverage, switch_site, kind, br)].append(
                    Site(source, br.line, br.col))
                continue
            # Absence from every .calcs trace is not evidence of untaintedness:
            # the reach count comes from a different binary, and within one
            # binary an untainted condition, an unreached branch and an
            # uninstrumented one all produce no record.  See module docstring.
            by_class[REACHED_TAINT_UNKNOWN if br.reached
                     else NEVER_REACHED].append(br)
            continue

        missing = coverage.missing(site)
        if not missing:
            by_class[TAINTED_COVERED].append(site)
            continue

        outcomes = {coverage.outcome.get(Target(site, d)) for d in missing}
        if outcomes <= {OUTCOME_UNSAT}:
            by_class[TAINTED_UNSAT].append(site)
        elif OUTCOME_TIMEOUT in outcomes:
            by_class[TAINTED_TIMEOUT].append(site)
        elif OUTCOME_DIVERGED in outcomes:
            # The solver answered but the input took another path.  Unresolved,
            # and specifically NOT unsat -- see driver._attempt.
            by_class[TAINTED_DIVERGED].append(site)
        else:
            by_class[TAINTED_OPEN].append(site)

    counts = {k: len(by_class.get(k, []))
              for k in (TAINTED_COVERED, TAINTED_UNSAT, TAINTED_TIMEOUT,
                        TAINTED_DIVERGED, TAINTED_OPEN, REACHED_TAINT_UNKNOWN,
                        NEVER_REACHED)}

    return Certificate(by_class=dict(by_class),
                       counts=counts,
                       # Saturation is withheld while ANY tainted direction is
                       # unresolved: open, timed out, or diverged.  Only
                       # covered and proven-unsat count toward the claim --
                       # "open == 0" alone would let a certificate made of
                       # timeouts print a proof.
                       tainted_saturated=(counts[TAINTED_OPEN] == 0
                                          and counts[TAINTED_TIMEOUT] == 0
                                          and counts[TAINTED_DIVERGED] == 0),
                       unknown_taint=(counts[NEVER_REACHED]
                                      + counts[REACHED_TAINT_UNKNOWN]),
                       source=source,
                       inherited=inherited,
                       inherited_collapsed=inherited_collapsed,
                       implicit_default=implicit_default,
                       case_labels=case_labels)


# -- passive certification ---------------------------------------------------

class CorpusScan(NamedTuple):
    coverage: SiteCoverage
    calcs_files: int
    seed_files: int
    # A seed with no .calcs understates taint: its observations are simply
    # missing from the certificate.
    seeds_without_calcs: int
    # A .calcs with no seed is evidence this corpus cannot reproduce -- the
    # signature of stale files in a reused directory.
    calcs_without_seed: int


def assemble_coverage(calcs_dir: str) -> CorpusScan:
    """Rebuild `SiteCoverage` from a corpus directory's `.calcs` files alone.

    The passive half of certification: no target execution, no seed
    generation, no solver -- only what DFSan already recorded, folded through
    the same scan/merge path the driver uses.  A seed's trace is expected next
    to it as `<seed>.calcs` (`util.experiment_util.get_calcs_file_path`).

    Only PAIRED `.calcs` become evidence.  An orphan trace (no seed beside
    it) describes an input the corpus cannot reproduce -- typically leftovers
    from an earlier corpus in a reused directory -- and ingesting it would
    let a branch read tainted-covered although no seed in the profdata corpus
    reaches it.  Orphans are counted, never merged.  The missing-`.calcs`
    count is the mirror-image signal (understated taint); both are returned
    so the command and the orchestrator can refuse the corpus.

    A malformed `.calcs` raises rather than being skipped: silently dropping
    evidence is exactly the understatement the certificate exists to prevent.
    """
    names = sorted(f for f in os.listdir(calcs_dir)
                   if os.path.isfile(os.path.join(calcs_dir, f)))
    calcs = [f for f in names if f.endswith('.calcs')]
    calcs_set = set(calcs)
    seeds = [f for f in names if not f.endswith('.calcs')]
    seed_set = set(seeds)

    coverage = SiteCoverage()
    orphans = 0
    for f in calcs:
        if f[:-len('.calcs')] not in seed_set:
            orphans += 1
            continue
        coverage.merge(scan_calcs(os.path.join(calcs_dir, f)))

    return CorpusScan(
        coverage=coverage,
        calcs_files=len(calcs),
        seed_files=len(seeds),
        seeds_without_calcs=sum(1 for s in seeds if s + '.calcs' not in calcs_set),
        calcs_without_seed=orphans)


OUTCOMES_FORMAT_VERSION = 2

# The outcome classes that carry solver/run evidence a passive scan cannot
# reconstruct; they are the only ones `apply_outcomes` transfers.  SOLVED is
# deliberately not transferable: coverage claims must come from the corpus
# being certified (whose .calcs show the direction taken), not from a file
# recalling that some earlier corpus once took it.  PENDING/ERROR classify as
# open anyway, so transferring them would change nothing.
_TRANSFERABLE_OUTCOMES = frozenset(
    (OUTCOME_UNSAT, OUTCOME_TIMEOUT, OUTCOME_DIVERGED))

# Binding metadata every outcomes file must carry.  An UNSAT verdict is a
# claim about one binary explored from one corpus under one budget; an
# outcomes file that does not identify them can be replayed against the
# wrong arm and quietly poison its certificate with stale proofs.
REQUIRED_OUTCOME_META = ('app', 'executable', 'executable_sha256', 'config',
                         'corpus_manifest')


def outcomes_meta(app: str, executable: str, config: Dict,
                  corpus_files: List[str],
                  inventory_hash: Optional[str] = None) -> Dict:
    """Binding metadata for `save_outcomes`.

    *corpus_files* is every seed the driver explored from -- the initial
    corpus plus everything it generated; their content digests become the
    originating-corpus manifest that `verify_outcomes_binding` later checks
    against the corpus being certified.  *inventory_hash* pins the
    measurement binary when the driver ran with --cov-binary/--cov-profdata.
    """
    from experiments.coverage_driver.afl_arm import sha256_file
    import datetime
    return {'app': app,
            'executable': os.path.abspath(executable),
            'executable_sha256': sha256_file(executable),
            'config': dict(config),
            'corpus_manifest': sorted(sha256_file(f) for f in corpus_files),
            'inventory_hash': inventory_hash,
            'created': datetime.datetime.now().isoformat(timespec='seconds')}


def save_outcomes(coverage: SiteCoverage, path: str, meta: Dict) -> int:
    """Persist per-target solver outcomes as JSON, bound to their origin.

    The driver's UNSAT/TIMEOUT/DIVERGED verdicts otherwise exist only in
    memory for the lifetime of the run; saving them lets a later passive
    certification of the same corpus restore those classes.  Directions are
    JSON-native -- true/false for bool sites, the integer case value or null
    for switch arms -- so they round-trip without an encoding.

    *meta* must come from `outcomes_meta`: a file without binding metadata
    is refused here rather than at apply time, so unbindable files are never
    written at all.
    """
    missing = [k for k in REQUIRED_OUTCOME_META if not meta.get(k)]
    if missing:
        raise ValueError("outcomes metadata is missing binding field(s) %s -- "
                         "build it with outcomes_meta()" % ', '.join(missing))
    records = []
    for target, outcome in sorted(
            coverage.outcome.items(),
            key=lambda kv: (kv[0].site.path, kv[0].site.line, kv[0].site.col,
                            str(kv[0].direction))):
        rec = {'path': target.site.path,
               'line': target.site.line,
               'col': target.site.col,
               'direction': target.direction,
               'outcome': outcome}
        if target.site.inst:
            rec['inst'] = target.site.inst
        unsat_from = coverage.unsat_from.get(target)
        if unsat_from:
            rec['unsat_from'] = sorted(unsat_from)
        shadow = getattr(coverage, 'unsat_shadow', {}).get(target)
        if shadow:
            # seed -> pins; [] records an unsat the repair reached whose
            # contradiction needs several pins together (no single shadow).
            rec['shadowed_by'] = {s: shadow[s] for s in sorted(shadow)}
        records.append(rec)
    payload = {'version': OUTCOMES_FORMAT_VERSION,
               'meta': meta,
               'outcomes': records}
    with open(path, 'w') as f:
        json.dump(payload, f, indent=1)
    return len(records)


def load_outcomes(path: str) -> Dict:
    with open(path, 'r') as f:
        data: Dict = json.load(f)
    if data.get('version') != OUTCOMES_FORMAT_VERSION:
        raise ValueError("unsupported solver-outcomes format %r in %s "
                         "(expected %d; v1 files are unbound to their origin "
                         "-- regenerate with the current driver)"
                         % (data.get('version'), path, OUTCOMES_FORMAT_VERSION))
    return data


def verify_outcomes_binding(meta: Dict,
                            corpus_digests: Set[str],
                            inventory: Optional[str],
                            expect_app: Optional[str] = None,
                            dfsan_binary: Optional[str] = None,
                            allow_unpinned: bool = False) -> List[str]:
    """Check that an outcomes file belongs to this certification.

    Returns the list of problems (empty = verified).  A mismatch is always a
    problem; a missing *inventory_hash* in the file is a problem unless
    *allow_unpinned* -- the file then cannot prove it was made against the
    same measurement binary.
    """
    problems: List[str] = []
    missing_keys = [k for k in REQUIRED_OUTCOME_META if not meta.get(k)]
    if missing_keys:
        problems.append("binding metadata missing: %s" % ', '.join(missing_keys))

    manifest = set(meta.get('corpus_manifest') or ())
    absent = manifest - corpus_digests
    if absent:
        problems.append(
            "%d of %d originating-corpus seed(s) are not in the corpus being "
            "certified -- these outcomes were computed from a different corpus"
            % (len(absent), len(manifest)))

    recorded_inv = meta.get('inventory_hash')
    if recorded_inv:
        if inventory is not None and recorded_inv != inventory:
            problems.append(
                "inventory hash mismatch: outcomes were made against %s, the "
                "binary being certified is %s" % (recorded_inv, inventory))
    elif not allow_unpinned:
        problems.append(
            "outcomes file carries no inventory hash, so it cannot prove it "
            "was made against this binary; rerun the driver with "
            "--cov-binary/--cov-profdata, or pass --allow-unpinned-outcomes")

    if expect_app and meta.get('app') != expect_app:
        problems.append("outcomes are for app %r, expected %r"
                        % (meta.get('app'), expect_app))

    if dfsan_binary:
        from experiments.coverage_driver.afl_arm import sha256_file
        digest = sha256_file(dfsan_binary)
        if digest != meta.get('executable_sha256'):
            problems.append(
                "dfsan binary sha256 mismatch: outcomes were made with %s, "
                "%s is %s" % (meta.get('executable_sha256'), dfsan_binary,
                              digest))
    return problems


def apply_outcomes(coverage: SiteCoverage, records: List[Dict]) -> int:
    """Fold saved solver outcomes into *coverage*; returns how many applied.

    Only the evidence-bearing classes transfer (see _TRANSFERABLE_OUTCOMES).
    A direction the corpus itself covers is never downgraded:
    `record_outcome` refuses to overwrite SOLVED, so corpus evidence always
    wins over the file.
    """
    applied = 0
    for rec in records:
        if rec.get('outcome') not in _TRANSFERABLE_OUTCOMES:
            continue
        site = Site(rec['path'], int(rec['line']), int(rec['col']),
                    int(rec.get('inst', 0)))
        for seed in rec.get('unsat_from') or (None,):
            coverage.record_outcome(site, rec['direction'], rec['outcome'], seed)
        applied += 1
    return applied


UNTRACEABLE_FORMAT_VERSION = 1


def write_untraceable_manifest(corpus_dir: str, path: str,
                               reason: str = '',
                               only: Optional[Set[str]] = None) -> int:
    """Record which corpus seeds have no .calcs, by name and content digest.

    Some inputs are genuinely untraceable: dfsan_parse aborts on e.g. a
    tainted FP write with no symbolic expression, deterministically, so a
    retry cannot help.  Recording them explicitly (rather than waving the
    whole corpus through with --allow-incomplete-corpus) keeps the
    certificate experimental: certify accepts a missing .calcs only when the
    seed is listed here with a matching digest, and reports the count as a
    caveat.  Returns how many seeds were recorded.

    *only* restricts the manifest to those basenames -- the caller has
    VERIFIED that exactly these failed deterministically for a known cause
    (orchestrate.verify_untraceable).  Without it every missing .calcs is
    recorded, which is acceptable only when the caller has already done that
    verification for the whole set; an unverified transient failure recorded
    here would convert a runner hiccup into an accepted, understated
    certificate.
    """
    from experiments.coverage_driver.afl_arm import sha256_file
    entries = []
    for f in sorted(os.listdir(corpus_dir)):
        full = os.path.join(corpus_dir, f)
        if (os.path.isfile(full) and not f.endswith('.calcs')
                and not os.path.exists(full + '.calcs')
                and (only is None or f in only)):
            entries.append({'file': f, 'sha256': sha256_file(full)})
    with open(path, 'w') as fh:
        json.dump({'version': UNTRACEABLE_FORMAT_VERSION,
                   'reason': reason, 'untraceable': entries}, fh, indent=1)
    return len(entries)


def load_untraceable(path: str) -> Dict[str, str]:
    """file basename -> sha256 from an untraceable manifest."""
    with open(path, 'r') as f:
        data = json.load(f)
    if data.get('version') != UNTRACEABLE_FORMAT_VERSION:
        raise ValueError("unsupported untraceable-manifest version %r in %s"
                         % (data.get('version'), path))
    return {e['file']: e['sha256'] for e in data.get('untraceable', ())}


def certificate_json(cert: Certificate) -> Dict:
    """The certificate as plain data, for the per-arm structured output."""
    def entry(x: object) -> Dict:
        if isinstance(x, CovBranch):
            return {'line': x.line, 'col': x.col,
                    'true_count': x.true_count, 'false_count': x.false_count}
        assert isinstance(x, Site)
        d = {'path': x.path, 'line': x.line, 'col': x.col}
        if x.inst:
            d['inst'] = x.inst
        return d
    return {'source': cert.source,
            'counts': cert.counts,
            'tainted_saturated': cert.tainted_saturated,
            'unknown_taint': cert.unknown_taint,
            'inherited': cert.inherited,
            'inherited_collapsed': cert.inherited_collapsed,
            'implicit_default': cert.implicit_default,
            'case_labels': cert.case_labels,
            'by_class': {k: [entry(x) for x in v]
                         for k, v in sorted(cert.by_class.items())}}


def _pin_kv(kv: str) -> Tuple[str, str]:
    name, sep, value = kv.partition('=')
    if not (sep and name and value):
        raise argparse.ArgumentTypeError("--pin wants NAME=SHA, got %r" % kv)
    return name, value


def main(argv: Optional[List[str]] = None) -> int:
    """Passive ingest-and-certify: certify an existing corpus, run nothing.

        python -m experiments.coverage_driver.certify \\
            --calcs-dir <corpus> --binary <cov-bin> --profdata <merged.profdata> \\
            --source <file.c> [--outcomes <solver_outcomes.json>] [--json-out <p>]
    """
    ap = argparse.ArgumentParser(
        description=main.__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--calcs-dir', required=True,
                    help="corpus directory holding seeds and their .calcs")
    ap.add_argument('--binary', required=True,
                    help="coverage-instrumented binary")
    ap.add_argument('--profdata', required=True,
                    help="merged .profdata covering this corpus")
    ap.add_argument('--ignore-source-regex', default=None, metavar='REGEX',
                    help="llvm-cov -ignore-filename-regex for the inventory hash; "
                         "must match the one the measurements and the driver used")
    ap.add_argument('--source', action='append', required=True,
                    help="source file to certify (repeatable)")
    ap.add_argument('--outcomes', default=None, metavar='PATH',
                    help="solver outcomes saved by a prior driver run "
                         "(run_coverage_driver_on.py --save-outcomes). Without "
                         "this no UNSAT/TIMEOUT/DIVERGED claim is made. The "
                         "file's binding metadata (originating-corpus manifest, "
                         "inventory hash, app) is verified before anything is "
                         "applied.")
    ap.add_argument('--expect-app', default=None, metavar='NAME',
                    help="require the outcomes file to be for this app_info "
                         "module")
    ap.add_argument('--dfsan-binary', default=None, metavar='PATH',
                    help="also verify the outcomes file's dfsan executable "
                         "sha256 against this binary")
    ap.add_argument('--allow-unpinned-outcomes', action='store_true',
                    help="accept an outcomes file with no inventory hash "
                         "(it then cannot prove it was made against this "
                         "binary). Mismatches are still refused.")
    ap.add_argument('--untraceable', default=None, metavar='PATH',
                    help="untraceable-seed manifest (write_untraceable_"
                         "manifest / the orchestrator's S6b). A seed missing "
                         "its .calcs is excused iff listed here with a "
                         "matching content digest; the count is reported as "
                         "an explicit caveat. dfsan_parse aborts "
                         "deterministically on some inputs (e.g. tainted FP "
                         "writes), so arm corpora can carry such seeds "
                         "legitimately.")
    ap.add_argument('--allow-incomplete-corpus', action='store_true',
                    help="diagnostic override: proceed although seeds are "
                         "missing their .calcs or orphan .calcs are present. "
                         "Orphan traces stay excluded from evidence either "
                         "way, and the certificate is marked non-experimental.")
    ap.add_argument('--llvm-cov', default=LLVM_COV)
    ap.add_argument('--pin', action='append', type=_pin_kv, default=[],
                    metavar='NAME=SHA',
                    help="repository revision pin(s) stamped into the JSON "
                         "certificate (provenance; the plan requires the "
                         "pinned SHAs in every result file). Repeatable.")
    ap.add_argument('--strict-observed-taint', action='store_true',
                    help="classify only on an exact (line,col) match with a "
                         "DFSan record; no case-label taint inheritance")
    ap.add_argument('--json-out', default=None,
                    help="also write the certificates as structured JSON")
    args = ap.parse_args(argv)

    scan = assemble_coverage(args.calcs_dir)
    stats = scan.coverage.stats()
    print("Corpus %s: %d .calcs file(s), %d seed file(s); %d tainted site(s), "
          "%d/%d direction(s) observed taken"
          % (args.calcs_dir, scan.calcs_files, scan.seed_files, stats['sites'],
             stats['directions_covered'], stats['directions_total']))
    excused = 0
    unexcused_missing = scan.seeds_without_calcs
    if scan.seeds_without_calcs and args.untraceable:
        from experiments.coverage_driver.afl_arm import sha256_file
        manifest = load_untraceable(args.untraceable)
        unexcused_missing = 0
        for f in sorted(os.listdir(args.calcs_dir)):
            full = os.path.join(args.calcs_dir, f)
            if (not os.path.isfile(full) or f.endswith('.calcs')
                    or os.path.exists(full + '.calcs')):
                continue
            if manifest.get(f) == sha256_file(full):
                excused += 1
            else:
                unexcused_missing += 1
        if excused:
            print("CAVEAT: %d seed(s) are untraceable (recorded in %s with "
                  "matching digests); their taint evidence is missing, so the "
                  "tainted classes may be understated by up to that many "
                  "seeds' observations." % (excused, args.untraceable))

    corpus_ok = True
    if unexcused_missing:
        corpus_ok = False
        print("ERROR: %d seed(s) have no .calcs%s -- their observations are "
              "missing, so the certificate would UNDERSTATE taint. Run the "
              "taint pass over the corpus first."
              % (unexcused_missing,
                 " and are not in the untraceable manifest"
                 if args.untraceable else ""),
              file=sys.stderr)
    if scan.calcs_without_seed:
        corpus_ok = False
        print("ERROR: %d orphan .calcs file(s) (no seed beside them) -- stale "
              "evidence this corpus cannot reproduce; they are EXCLUDED from "
              "the certificate." % scan.calcs_without_seed, file=sys.stderr)
    if not corpus_ok and not args.allow_incomplete_corpus:
        print("Refusing to certify a mismatched corpus. Pass "
              "--allow-incomplete-corpus only for diagnostics -- such a "
              "certificate is not an experimental result.", file=sys.stderr)
        return 2
    if scan.calcs_files == 0 or (scan.calcs_files == scan.calcs_without_seed):
        # A corpus whose seeds are ALL verified-untraceable is a legitimate
        # degenerate case (genann/tulip: every seed float-rejected): there is
        # no taint evidence by construction, not by omission.  Certify from
        # coverage alone -- every covered site is REACHED_TAINT_UNKNOWN,
        # uncovered sites NEVER_REACHED -- under the caveat printed above.
        fully_excused = (scan.calcs_files == 0 and excused
                         and not unexcused_missing
                         and not scan.calcs_without_seed)
        if not fully_excused:
            print("ERROR: no usable .calcs in %s -- nothing to certify. Run "
                  "the taint pass over the corpus first." % args.calcs_dir,
                  file=sys.stderr)
            return 2
        print("NOTE: all %d seed(s) verified-untraceable; certifying from "
              "coverage alone (no TAINTED_* class can appear)." % excused)

    # The filtered branch inventory of the binary being certified: recorded in
    # the JSON output (§3b.3 comparability) and used to verify that supplied
    # solver outcomes were made against this same binary.
    from experiments.coverage_driver import afl_arm as afl_arm_mod
    inventory = afl_arm_mod.inventory_hash(
        afl_arm_mod.run_export(args.binary, args.profdata, args.llvm_cov,
                               ignore_regex=args.ignore_source_regex or None))

    applied = 0
    if args.outcomes:
        data = load_outcomes(args.outcomes)
        corpus_digests = {afl_arm_mod.sha256_file(os.path.join(args.calcs_dir, f))
                          for f in os.listdir(args.calcs_dir)
                          if os.path.isfile(os.path.join(args.calcs_dir, f))
                          and not f.endswith('.calcs')}
        problems = verify_outcomes_binding(
            data.get('meta') or {}, corpus_digests, inventory,
            expect_app=args.expect_app, dfsan_binary=args.dfsan_binary,
            allow_unpinned=args.allow_unpinned_outcomes)
        if problems:
            print("Refusing to apply solver outcomes from %s:" % args.outcomes,
                  file=sys.stderr)
            for p in problems:
                print("  - %s" % p, file=sys.stderr)
            return 2
        applied = apply_outcomes(scan.coverage, data['outcomes'])
        print("Verified binding and applied %d solver outcome(s) from %s"
              % (applied, args.outcomes))
    mode = 'driver-outcomes' if args.outcomes else 'passive'

    certs = []
    for source in args.source:
        cert = build(scan.coverage, args.binary, args.profdata, source,
                     args.llvm_cov,
                     inherit_switch_taint=not args.strict_observed_taint)
        if not args.outcomes:
            # Structurally guaranteed today (no outcome map -> every missing
            # direction is OPEN); kept as a hard check so an edit to build()
            # cannot silently let a passive run make solver claims.
            leaked = {k: cert.counts[k]
                      for k in (TAINTED_UNSAT, TAINTED_TIMEOUT, TAINTED_DIVERGED)
                      if cert.counts[k]}
            if leaked:
                raise RuntimeError(
                    "passive certification produced solver-evidence classes "
                    "%r for %s; refusing to emit an unsupportable certificate"
                    % (leaked, source))
        certs.append(cert)
        print()
        print(cert.summary())
    if mode == 'passive':
        print()
        print("Passive certificate: no solver outcomes supplied, so no "
              "UNSAT/TIMEOUT/DIVERGED claim is made; every tainted-and-missing "
              "direction is reported TAINTED_OPEN.")

    if args.json_out:
        payload = {'mode': mode,
                   'pins': dict(args.pin),
                   'calcs_dir': os.path.abspath(args.calcs_dir),
                   'binary': os.path.abspath(args.binary),
                   'profdata': os.path.abspath(args.profdata),
                   'inventory_hash': inventory,
                   'outcomes_file': (os.path.abspath(args.outcomes)
                                     if args.outcomes else None),
                   'outcomes_applied': applied,
                   # True when every seed's evidence is accounted for: each
                   # has its .calcs or a matching untraceable-manifest entry,
                   # and no orphan trace was present.  False means the run
                   # used the --allow-incomplete-corpus diagnostic override
                   # and is not an experimental result.
                   'corpus_complete': corpus_ok,
                   'untraceable_excused': excused,
                   'corpus': {'calcs_files': scan.calcs_files,
                              'seed_files': scan.seed_files,
                              'seeds_without_calcs': scan.seeds_without_calcs,
                              'calcs_without_seed': scan.calcs_without_seed,
                              'coverage_stats': stats},
                   'certificates': [certificate_json(c) for c in certs]}
        with open(args.json_out, 'w') as f:
            json.dump(payload, f, indent=1)
        print("\nJSON certificate: %s" % args.json_out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
