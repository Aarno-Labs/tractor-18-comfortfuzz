"""Branch-site identity for coverage-driven exploration.

The branch flipper keys coverage on `guid`, which identifies a *symbolic
expression*.  For a coverage objective that is the wrong unit: the same source
branch reached with a different expression gets a fresh guid and is re-solved
as a brand new target.  Measured on a binary-format parser, 7,307 dynamic
constraint records collapse to 220 guids but only 127 source sites -- roughly
40% of the guid-keyed worklist is redundant work for coverage purposes.

This module keys on the source site instead: (path, line, col).  That is the
same unit `llvm-cov` counts, which lets the classifier cross-reference the two.
"""
import json
import os

from collections import defaultdict
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from util.gz_json import open_maybe_gzip


class Site(NamedTuple):
    """A source-level branch site -- the unit llvm-cov counts."""
    path: str
    line: int
    col: int
    # DFSan instruction id of the terminator, or 0 under (line, col) identity.
    # Macro bodies and `&&` chains put several conditions on one (line, col).
    inst: int = 0

    def short(self) -> str:
        """'build/.../file.c:1234:7', or basename:line:col if no build/ marker."""
        marker = 'build/'
        idx = self.path.find(marker)
        shown = self.path[idx:] if idx != -1 else os.path.basename(self.path)
        tag = "#%d" % self.inst if self.inst else ""
        return "%s:%d:%d%s" % (shown, self.line, self.col, tag)


IDENTITY_LINECOL = 'linecol'
IDENTITY_ID = 'id'


# A branch direction.  bool constraints use True/False; switch constraints use
# the integer case value, or None for the default arm.
Direction = object


class CalcsScan(NamedTuple):
    """Everything one .calcs file tells us, keyed by site."""
    # guid -> the site it belongs to.  Needed to map Constraint objects (which
    # carry a guid) back onto sites during scheduling.
    guid_to_site: Dict[str, Site]
    # site -> directions observed in this run
    site_directions: Dict[Site, Set]
    # site -> 'bool' | 'switch'
    site_kind: Dict[Site, str]
    # site -> tuple of switch case values (empty for bool sites)
    site_cases: Dict[Site, Tuple]
    # site -> number of dynamic occurrences in this run.  A high count means a
    # loop body; the scheduler uses this to decide how hard to work on it.
    site_occurrences: Dict[Site, int]


def _direction_of(raw: dict):
    """Extract the taken-direction from a raw calcs record."""
    if raw['type'] == 'bool':
        # The JSON encodes booleans as the strings 'True'/'False'.
        result = raw['result']
        if isinstance(result, str):
            return result == 'True'
        return bool(result)
    cases = raw.get('cases', [])
    value = raw['value']
    # A switch whose value matches no case took the default arm, recorded as None.
    return value if value in cases else None


def scan_calcs(calcs_file: str, identity: str = IDENTITY_LINECOL) -> CalcsScan:
    """Read a .calcs file and summarise it by source site.

    *identity* 'id' keys sites on the record's DFSan instruction id as well,
    so each condition of a macro body or `&&` chain is its own site.

    Deliberately avoids Z3 expression parsing -- only the plain JSON fields are
    read, so this is cheap enough to run over a whole corpus every round.
    """
    with open_maybe_gzip(calcs_file) as f:
        calcs = json.load(f)

    guid_to_site: Dict[str, Site] = {}
    site_directions: Dict[Site, Set] = defaultdict(set)
    site_kind: Dict[Site, str] = {}
    site_cases: Dict[Site, Tuple] = {}
    site_occurrences: Dict[Site, int] = defaultdict(int)

    for raw in calcs.get('extra', []):
        ctype = raw.get('type')
        if ctype not in ('bool', 'switch'):
            continue
        guid = raw.get('id')
        if guid is None:
            continue

        inst = int(guid) if identity == IDENTITY_ID else 0
        site = Site(raw.get('path', ''), int(raw.get('line', 0)), int(raw.get('col', 0)), inst)
        guid_to_site[guid] = site
        site_kind[site] = ctype
        if ctype == 'switch':
            site_cases[site] = tuple(raw.get('cases', []))
        else:
            site_cases.setdefault(site, ())
        site_directions[site].add(_direction_of(raw))
        site_occurrences[site] += 1

    return CalcsScan(guid_to_site=guid_to_site,
                     site_directions=dict(site_directions),
                     site_kind=site_kind,
                     site_cases=site_cases,
                     site_occurrences=dict(site_occurrences))


def all_directions(kind: str, cases: Tuple) -> Set:
    """Every direction a site of this kind can take.

    For a switch that is every declared case plus None for the default arm.
    Note this is the set of arms the *instrumentation* reports, which is what
    we can observe; it is not necessarily every arm in the source.
    """
    if kind == 'switch':
        return set(cases) | {None}
    return {True, False}
