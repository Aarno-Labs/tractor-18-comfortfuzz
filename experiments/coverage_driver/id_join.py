"""ID-based join from DFSan runtime records to source coverage obligations.

Replaces the coordinate join in `construct_coverage.DecisionJoin`.  No source
position takes part in identity at any step:

    .calcs event_id  ->  !dfsan.id on a terminator  ->  the block it dominates
                     ->  @__profc_* counter index   ->  coverage region
                     ->  obligation

Both halves are already emitted at -O0 by the combined `covdfsan` build; see
`experiments/coverage/enumeration/CONSTRUCT_ID_HANDOFF.md` for the validation
(659 of 673 binn.c branch regions resolved, 0 multi-predecessor violations).

An event_id encodes the module that owns it, so records address the bitcode
DFSan already dumps to `<tree>/bytecode/<module_id>`:

    [4 bits type][32 bits module id][28 bits instruction id]

Type 1 is `ID_INST` (`compiler-rt/lib/dfsan/dfsan_utils/ir_utils.h`).
"""
import os
import re
import subprocess

from typing import Dict, List, NamedTuple, Optional, Tuple
from util.paths import LLVM_DIS

ID_TYPE_MASK = 0xF000000000000000
ID_MODULE_MASK = 0x0FFFFFFFF0000000
ID_INST_MASK = 0x000000000FFFFFFF
ID_TYPE_INST = 1


def decode_event_id(event_id: int) -> Tuple[int, int, int]:
    """(type, module_id, instruction_id) for a DFSan object ID."""
    return ((event_id & ID_TYPE_MASK) >> 60,
            (event_id & ID_MODULE_MASK) >> 28,
            event_id & ID_INST_MASK)


# Outcome of a decision, as the manifest names it.
OUT_TRUE = 'true'
OUT_FALSE = 'false'


class Decision(NamedTuple):
    """One IR decision, addressed by the ID DFSan stamped on it."""
    dfsan_id: int
    kind: str                     # 'br' | 'switch' | 'select'
    func: str
    block: str                    # block holding the terminator
    successors: Dict[str, object]  # block name -> outcome (bool, or case value)


class CounterSite(NamedTuple):
    """Where a profile counter is updated, and what decided it."""
    func: str
    index: int
    block: str
    select_backed: bool           # incremented by a value, not by literal 1
    select_id: Optional[int]      # the select's own dfsan.id, when select_backed


_DEFINE = re.compile(r'^define .*?@([\w.$]+)\(')
_LABEL = re.compile(r'^([\w.$]+):\s*(?:;\s*preds = (.*))?$')
_MDSTR = re.compile(r'^!(\d+) = !\{!"(\d+)"\}')
_DFSAN_ID = re.compile(r'!dfsan\.id !(\d+)')
# Counter globals embed the filename for internal-linkage functions, so the
# name can contain dots: @__profc_binn.c_IsValidBinnHeader.  A \w+ pattern
# silently matches nothing and collapses every such counter to index 0.
_GEP = re.compile(r'@__profc_[\w.$]+, i32 0, i32 (\d+)\)')
_PROFC_BARE = re.compile(r'=\s*load i64, ptr @__profc_[\w.$]+,')
_PGO_ADD = re.compile(r'add i64 %pgocount\d*, (\S+?)[,\s]')
_BR = re.compile(r'br i1 %\S+, label %([\w.$]+), label %([\w.$]+)')
_SWITCH = re.compile(r'^\s*switch \w+ %?\S+, label %([\w.$]+)\s*\[')
_CASE = re.compile(r'^\s*\w+ (-?\d+), label %([\w.$]+)')
_SELECT = re.compile(r'=\s*select i1 ')


class IRIndex:
    """Everything the join needs from one DFSan-dumped bitcode module."""

    def __init__(self, module_id: int) -> None:
        self.module_id = module_id
        self.decisions: Dict[int, Decision] = {}                 # dfsan_id -> Decision
        self.counters: Dict[Tuple[str, int], CounterSite] = {}   # (func, idx) -> site
        self.preds: Dict[Tuple[str, str], List[str]] = {}        # (func, blk) -> preds
        self.term_at: Dict[Tuple[str, str], int] = {}            # (func, blk) -> dfsan_id
        self.selects_in: Dict[Tuple[str, str], List[int]] = {}   # (func, blk) -> select ids

    # -- construction --------------------------------------------------------
    @classmethod
    def from_bitcode(cls, path: str, module_id: int,
                     llvm_dis: str = LLVM_DIS) -> 'IRIndex':
        ll = subprocess.run([llvm_dis, '-o', '-', path], check=True,
                            stdout=subprocess.PIPE).stdout.decode('utf-8', 'replace')
        return cls.from_ll(ll, module_id)

    @classmethod
    def from_ll(cls, text: str, module_id: int) -> 'IRIndex':
        self = cls(module_id)
        lines = text.split('\n')

        md: Dict[str, int] = {}
        for line in lines:
            m = _MDSTR.match(line)
            if m:
                md[m.group(1)] = int(m.group(2))

        def ident(line: str) -> Optional[int]:
            m = _DFSAN_ID.search(line)
            return md.get(m.group(1)) if m else None

        func: Optional[str] = None
        blk = ''
        pending_ctr: Optional[int] = None
        in_switch = False
        sw_block = ''
        sw_succ: Dict[str, object] = {}
        sw_id: Optional[int] = None

        for line in lines:
            m = _DEFINE.match(line)
            if m:
                # DFSan renames functions; the counter globals keep the
                # original name, which is what the coverage mapping uses.
                func = m.group(1)
                if func.endswith('.dfsan'):
                    func = func[:-len('.dfsan')]
                blk, pending_ctr = 'entry', None
                self.preds[(func, blk)] = []
                continue
            if line == '}':
                func = None
                continue
            if func is None:
                continue

            m = _LABEL.match(line)
            if m:
                blk = m.group(1)
                self.preds[(func, blk)] = [
                    p.strip().lstrip('%') for p in (m.group(2) or '').split(',') if p.strip()]
                pending_ctr = None
                continue

            if 'pgocount' in line and '= load' in line:
                g = _GEP.search(line)
                idx = int(g.group(1)) if g else (0 if _PROFC_BARE.search(line) else None)
                if idx is not None:
                    pending_ctr = idx
                    self.counters.setdefault(
                        (func, idx), CounterSite(func, idx, blk, False, None))
                continue

            m = _PGO_ADD.search(line)
            if m and pending_ctr is not None:
                # `add i64 %pgocount, 1` is an ordinary block counter.  A
                # non-literal addend means the counter is incremented *by the
                # condition*, which is how a branchless ternary is counted --
                # there is no block edge to attribute, so the select's own ID
                # is the only correct answer.
                if not m.group(1).isdigit():
                    key = (func, pending_ctr)
                    prev = self.counters.get(key)
                    if prev is not None:
                        # The `add` carries its own dfsan.id; the decision is
                        # the `select` in the same block.  Resolved in a second
                        # pass because the add can precede the select in block
                        # order.
                        self.counters[key] = prev._replace(select_backed=True)
                pending_ctr = None
                continue

            if in_switch:
                c = _CASE.match(line)
                if c:
                    sw_succ[c.group(2)] = int(c.group(1))
                if sw_id is None:
                    sw_id = ident(line)
                if ']' in line:
                    in_switch = False
                    if sw_id is not None:
                        self.decisions[sw_id] = Decision(sw_id, 'switch', func,
                                                         sw_block, dict(sw_succ))
                        self.term_at[(func, sw_block)] = sw_id
                continue

            m = _SWITCH.match(line)
            if m:
                in_switch, sw_block = True, blk
                sw_succ = {m.group(1): None}       # default arm
                sw_id = ident(line)
                continue

            m = _BR.search(line)
            if m:
                did = ident(line)
                if did is not None:
                    self.decisions[did] = Decision(
                        did, 'br', func, blk,
                        {m.group(1): True, m.group(2): False})
                    self.term_at[(func, blk)] = did
                continue

            if _SELECT.search(line):
                did = ident(line)
                if did is not None:
                    self.decisions[did] = Decision(did, 'select', func, blk, {})
                    self.selects_in.setdefault((func, blk), []).append(did)

        # Second pass: bind each select-backed counter to the select in its
        # block.  Exactly one is expected; anything else is left unbound and
        # surfaces as an unresolved region rather than a guess.
        for key, site in list(self.counters.items()):
            if not site.select_backed:
                continue
            cands = self.selects_in.get((site.func, site.block), [])
            if len(cands) == 1:
                self.counters[key] = site._replace(select_id=cands[0])

        return self


# ---------------------------------------------------------------------------
# Coverage mapping: region -> counter id
# ---------------------------------------------------------------------------
class BranchRegion(NamedTuple):
    func: str
    file_id: int
    span: Tuple[int, int, int, int]      # line_start, col_start, line_end, col_end
    counters: Tuple[int, ...]            # bare `#N` sides, in source order


_MAP_FUNC = re.compile(r'^(\S+):\s*$')
_MAP_BRANCH = re.compile(r'^\s*Branch,File (\d+), (\d+):(\d+) -> (\d+):(\d+) = (.*)$')
_BARE = re.compile(r'^#(\d+)$')


def _split_top(expr: str) -> List[str]:
    """Split a counter expression pair at the top-level comma."""
    depth = 0
    for i, ch in enumerate(expr):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == ',' and depth == 0:
            return [expr[:i].strip(), expr[i + 1:].strip()]
    return [expr.strip()]


def parse_coverage_mapping(text: str) -> List[BranchRegion]:
    """Parse `clang -Xclang -dump-coverage-mapping` output.

    Only the bare `#N` sides are usable as identity: clang allocates a real
    counter for at most one side of a branch region and derives the other with
    `subtractCounters`.  One anchored side is enough -- it identifies the
    *construct*, and the outcome comes from which edge the counter block sits on.
    """
    out: List[BranchRegion] = []
    func = ''
    for line in text.split('\n'):
        m = _MAP_FUNC.match(line)
        if m:
            # Internal-linkage functions are file-qualified in the mapping
            # (`binn.c:IsValidBinnHeader`) but not in the IR.
            func = m.group(1).split(':')[-1]
            continue
        m = _MAP_BRANCH.match(line)
        if not m:
            continue
        counters = tuple(int(b.group(1)) for b in
                         (_BARE.match(s) for s in _split_top(m.group(6))) if b)
        out.append(BranchRegion(func, int(m.group(1)),
                                (int(m.group(2)), int(m.group(3)),
                                 int(m.group(4)), int(m.group(5))), counters))
    return out


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------
# Why a region could not be resolved.  Every one of these is a named class --
# an unresolved region that is none of them is a bug, not a coverage gap.
UNRES_NO_COUNTER = 'implicit_switch_default'   # both sides are expressions
UNRES_NO_IR = 'counter_absent_from_ir'
UNRES_MULTI_PRED = 'counter_block_not_single_pred'
UNRES_NO_DECISION = 'predecessor_is_not_a_decision'
UNRES_NO_ID = 'decision_carries_no_dfsan_id'


class Resolution(NamedTuple):
    region: BranchRegion
    dfsan_id: Optional[int]
    via: str                     # 'br' | 'switch' | 'select' | failure reason
    outcome: object              # True/False for br; None where not pinned


def resolve(regions: List[BranchRegion], ir: IRIndex) -> List[Resolution]:
    """Map each branch region to the DFSan ID of the decision that governs it."""
    out: List[Resolution] = []
    for r in regions:
        if not r.counters:
            out.append(Resolution(r, None, UNRES_NO_COUNTER, None))
            continue
        idx = r.counters[0]
        site = ir.counters.get((r.func, idx))
        if site is None:
            out.append(Resolution(r, None, UNRES_NO_IR, None))
            continue
        if site.select_backed and site.select_id is None:
            out.append(Resolution(r, None, UNRES_NO_ID, None))
            continue
        if site.select_backed:
            # Never fall through to the block rule here: a select's counter
            # lives in whatever block the expression sits in, so the
            # predecessor is a *neighbouring* decision.  Doing so silently
            # misattributes -- the original defect in a new form.
            out.append(Resolution(r, site.select_id, 'select', None))
            continue
        preds = ir.preds.get((r.func, site.block), [])
        if len(preds) != 1:
            out.append(Resolution(r, None, UNRES_MULTI_PRED, None))
            continue
        did = ir.term_at.get((r.func, preds[0]))
        if did is None:
            out.append(Resolution(r, None, UNRES_NO_DECISION, None))
            continue
        d = ir.decisions[did]
        out.append(Resolution(r, did, d.kind, d.successors.get(site.block)))
    return out
