"""Presumed-tainted branches: turning "never reached" into a work item.

`certify.py` can only speak about branches DFSan actually observed with a
tainted condition.  Everything else lands in `NEVER_REACHED`, whose taint
status is unknown -- and the loop has no way to act on it, because a branch
that never executed produced no constraint to negate.

That bucket is not uniformly opaque.  Three static facts let us *presume* taint
for branches the traces never carried, seeded by the branches they did:

  R1 switch-arm   an arm of a switch whose scrutinee was observed tainted.  The
                  strongest of the three: the .calcs record for a tainted
                  switch already enumerates its case values, so an unvisited
                  arm is a known equality target, not a guess.
  R2 same-value   a condition that tests an identifier which appears in an
                  observed-tainted condition inside the same function.  This is
                  a source-level approximation of an SSA def-use walk; it is
                  the weakest rule and it over-promotes (see below).
  R3 arg-taint    every condition in a function that is *called* with an
                  argument carrying an identifier from a tainted condition in
                  the caller.  Reaches code no trace has entered at all.

None of this is proof, and it must never strengthen the certificate's
confidence claim, which is about *observed* taint.  The error direction is what
makes it safe to act on: over-promoting costs solver time and shows up as
`unsat`, whereas the mirror-image mistake -- declaring a branch dead -- silently
caps every later round.

What the loop does with it
--------------------------
A presumed site cannot be targeted directly (no constraint exists for it).  Its
value is *prioritisation*: an uncovered target whose block contains presumed
sites unlocks new territory when solved, while one that does not merely fills
in a branch of already-explored code.  `unlock_scores` turns the presumption
set into a per-target score, and `schedule.plan_seed` prefers high scores
inside each rank.  With a bounded attempt budget that changes what gets solved.
"""
import re

from collections import defaultdict
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from experiments.coverage_driver.sites import Site
from experiments.coverage_driver.worklist import SiteCoverage, Target


# Identifiers that carry no dataflow meaning for R2/R3 matching.
_NOISE = frozenset("""
if else while for switch case default return break continue goto do sizeof
int char long short void unsigned signed const static inline struct union enum
NULL TRUE FALSE BOOL byte size len ptr p i j n
""".split())

_CTRL = re.compile(r'\b(if|while|for|switch)\s*\(')
_CASE = re.compile(r'^\s*(case\b[^:]*|default\s*)\:')
_ELSE = re.compile(r'^\s*\}?\s*else\b')
_FUNC = re.compile(r'^[A-Za-z_][\w \t\*]*\b(\w+)\s*\([^;]*\)\s*\{?\s*$')
_CALL = re.compile(r'\b(\w+)\s*\(')
_NULLGUARD = re.compile(r'==\s*NULL|!=\s*NULL|^\s*!\w+$')


class Guard(NamedTuple):
    """A control-flow edge: taking *side* of the branch at *line* enters body."""
    line: int
    side: object            # True/False for if/while/for; 'case' for switch arms
    body: Tuple[int, int]   # inclusive source-line range entered by that side


class Structure(NamedTuple):
    guards: List[Guard]
    # line -> enclosing switch statement line, for case/default labels
    case_to_switch: Dict[int, int]
    # line -> (function name, first line, last line)
    line_func: Dict[int, str]
    # function name -> (first line, last line)
    func_extent: Dict[str, Tuple[int, int]]


def _strip(line: str) -> str:
    return re.sub(r'//.*|/\*.*?\*/', '', line)


def _matching_brace(lines: Sequence[str], start: int) -> int:
    """Line index (1-based, inclusive) of the '}' closing the '{' on *start*."""
    depth = 0
    for i in range(start, len(lines) + 1):
        code = _strip(lines[i - 1])
        depth += code.count('{') - code.count('}')
        if depth <= 0 and i > start:
            return i
        if depth <= 0 and '{' in code and '}' in code:
            return i
    return len(lines)


def parse_structure(source_path: str) -> Structure:
    """Brace-depth scan of a C file: block extents, switch arms, function spans.

    Deliberately not a parser.  It is accurate enough on ordinary C to say
    which lines a branch guards, which is all the scoring needs; a miss shows
    up as a slightly wrong priority, never as a wrong coverage claim.
    """
    with open(source_path, 'r', errors='replace') as f:
        lines = f.read().split('\n')

    guards: List[Guard] = []
    case_to_switch: Dict[int, int] = {}
    line_func: Dict[int, str] = {}
    func_extent: Dict[str, Tuple[int, int]] = {}

    sw_stack: List[Tuple[int, int]] = []   # (switch line, brace depth outside it)
    depth = 0
    cur_func: Optional[str] = None
    func_start = 0

    for i, raw in enumerate(lines, 1):
        code = _strip(raw)

        if depth == 0:
            m = _FUNC.match(raw)
            if m and not raw.lstrip().startswith(('return', 'if', 'while', 'for', 'switch')):
                if cur_func:
                    func_extent[cur_func] = (func_start, i - 1)
                cur_func, func_start = m.group(1), i
        if cur_func:
            line_func[i] = cur_func

        if _CASE.match(code) and sw_stack:
            case_to_switch[i] = sw_stack[-1][0]

        for m in _CTRL.finditer(code):
            kw, at = m.group(1), i
            if kw == 'switch':
                sw_stack.append((at, depth))
                body = (i, _matching_brace(lines, i))
                guards.append(Guard(line=at, side='case', body=body))
                continue
            # Body is the braced block if one opens here or on the next line,
            # otherwise the single statement that follows.
            if '{' in code[m.end():]:
                body = (i, _matching_brace(lines, i))
            elif i < len(lines) and '{' in _strip(lines[i]):
                body = (i + 1, _matching_brace(lines, i + 1))
            else:
                tail = code[m.end():].strip()
                body = (i, i) if tail.rstrip(') ').strip() else (i + 1, i + 1)
            guards.append(Guard(line=at, side=True, body=body))

        if _ELSE.match(code):
            # Attach the else block to the nearest preceding if as its False side.
            prev = None
            for g in reversed(guards):
                if g.side is True and g.line < i:
                    prev = g
                    break
            if prev is not None:
                if '{' in code:
                    body = (i, _matching_brace(lines, i))
                elif i < len(lines) and '{' in _strip(lines[i]):
                    body = (i + 1, _matching_brace(lines, i + 1))
                else:
                    body = (i, i)
                guards.append(Guard(line=prev.line, side=False, body=body))

        depth += code.count('{') - code.count('}')
        while sw_stack and depth <= sw_stack[-1][1]:
            sw_stack.pop()
        if cur_func and depth == 0 and i > func_start and '}' in code:
            func_extent[cur_func] = (func_start, i)
            cur_func = None

    if cur_func:
        func_extent[cur_func] = (func_start, len(lines))
    return Structure(guards=guards, case_to_switch=case_to_switch,
                     line_func=line_func, func_extent=func_extent)


def _idents(text: str) -> Set[str]:
    return {t for t in re.findall(r'[A-Za-z_]\w*', text)
            if t not in _NOISE and not t.isupper()}


class Presumption(NamedTuple):
    """One presumed-tainted branch direction and the rule that promoted it."""
    line: int
    col: int
    side: str          # 'T' | 'F'
    rule: str          # 'R1' | 'R2' | 'R3'


def presume(source_path: str,
            structure: Structure,
            tainted_sites: Iterable[Tuple[int, int]],
            tainted_switch_lines: Iterable[int],
            uncovered_directions: Iterable[Tuple[int, int, str]],
            rules: Sequence[str] = ('R1', 'R2', 'R3'),
            ) -> List[Presumption]:
    """Promote never-observed branch directions to presumed-tainted.

    *uncovered_directions* is llvm-cov's inventory of (line, col, 'T'|'F') that
    no input has taken -- the `NEVER_REACHED` bucket plus anything else the
    corpus missed.  Only those are candidates; a branch already covered needs
    no promotion.
    """
    with open(source_path, 'r', errors='replace') as f:
        lines = f.read().split('\n')

    def text(ln: int) -> str:
        return lines[ln - 1] if 0 < ln <= len(lines) else ''

    tainted = set(tainted_sites)
    tsw = set(tainted_switch_lines)

    # R2/R3 support: identifiers appearing in an observed-tainted condition,
    # grouped by the function that contains it.
    tainted_idents_by_func: Dict[str, Set[str]] = defaultdict(set)
    for (ln, _col) in tainted:
        fn = structure.line_func.get(ln)
        if fn:
            tainted_idents_by_func[fn] |= _idents(text(ln))

    # R3: a function is arg-tainted if some call to it passes an identifier
    # that appears in a tainted condition in the calling function.
    arg_tainted_funcs: Set[str] = set()
    if 'R3' in rules:
        for ln, raw in enumerate(lines, 1):
            caller = structure.line_func.get(ln)
            if not caller:
                continue
            hot = tainted_idents_by_func.get(caller)
            if not hot:
                continue
            for m in _CALL.finditer(_strip(raw)):
                callee = m.group(1)
                if callee not in structure.func_extent or callee == caller:
                    continue
                args = _strip(raw)[m.end():]
                if _idents(args) & hot:
                    arg_tainted_funcs.add(callee)

    out: List[Presumption] = []
    for (ln, col, side) in uncovered_directions:
        src = text(ln)
        rule = None
        if 'R1' in rules and structure.case_to_switch.get(ln) in tsw:
            rule = 'R1'
        elif 'R2' in rules:
            fn = structure.line_func.get(ln)
            hot = tainted_idents_by_func.get(fn or '', set())
            # Skip pure NULL/optional-pointer guards: those are decided at the
            # call site, and promoting them is the rule's main false positive.
            if hot and _idents(src) & hot and not _NULLGUARD.search(src):
                rule = 'R2'
        if rule is None and 'R3' in rules:
            fn = structure.line_func.get(ln)
            if fn in arg_tainted_funcs and not _NULLGUARD.search(src):
                rule = 'R3'
        if rule:
            out.append(Presumption(line=ln, col=col, side=side, rule=rule))
    return out


def unlock_scores(coverage: SiteCoverage,
                  structure: Structure,
                  presumptions: Sequence[Presumption],
                  ) -> Dict[Target, int]:
    """Score each uncovered target by how much presumed-tainted code it opens.

    Taking the missing direction of a branch enters a block; every presumed
    site inside that block is territory the loop cannot otherwise reach.  A
    target that opens nothing still gets attempted -- it just goes later.
    """
    by_line: Dict[int, List[Guard]] = defaultdict(list)
    for g in structure.guards:
        by_line[g.line].append(g)

    pres_lines = [p.line for p in presumptions]
    scores: Dict[Target, int] = {}
    for target in coverage.uncovered():
        line = target.site.line
        hits = 0
        for g in by_line.get(line, ()):
            # switch: any missing arm may enter any not-yet-taken arm's body,
            # so the whole switch body counts (an over-count that ranks the
            # switch high, which is the intent).
            if g.side == 'case' or g.side is target.direction or isinstance(target.direction, int):
                lo, hi = g.body
                hits += sum(1 for pl in pres_lines if lo <= pl <= hi)
        if hits:
            scores[target] = hits
    return scores


def summarise(presumptions: Sequence[Presumption]) -> str:
    by_rule: Dict[str, int] = defaultdict(int)
    for p in presumptions:
        by_rule[p.rule] += 1
    parts = ", ".join("%s=%d" % (r, by_rule[r]) for r in sorted(by_rule))
    return "presumed-tainted directions: %d (%s)" % (len(presumptions), parts or "none")
