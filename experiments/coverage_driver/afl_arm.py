"""Support for the AFL++ arm of the coverage experiment.

The arm protocol (preregistered in tractor_apps_execution_plan.md §3a):
fixed-random-seed afl-fuzz in 10-minute rounds; stop when a round adds
< 2pp branch coverage AND < 10 new branch directions; at most 3 rounds.

Two measurement-discipline rules from §3b shape everything here:

  * Fuzzing builds never produce numbers.  The afl-clang-fast binary exists
    only to run afl-fuzz; every number comes from replaying the corpus
    through the app's `default/` (DFSan+llvm-cov) build.
  * Content-addressed staging.  The replay cache is keyed by seed basename
    (`coverage_runner._profraw_path`), so same-named different-content seeds
    silently reuse stale profiles.  Every staged seed is therefore named
    `<sha256-prefix>.<ext>`, which makes basenames content-unique and turns
    the cache into a correct incremental replay.

This module holds the pieces that need no AFL++ and no target binary --
staging, the stop rule, llvm-cov export parsing, the inventory hash -- so
they are unit-testable; `run_afl_arm_on.py` is the command that wires them
to afl-fuzz and the replay.
"""
import hashlib
import json
import os
import shutil
import subprocess

from typing import Dict, List, NamedTuple, Optional, Tuple
from util.paths import LLVM_COV


class Protocol(NamedTuple):
    """The preregistered round protocol, with §3a defaults."""
    round_secs: int = 600
    max_rounds: int = 3
    # Stop when a round adds LESS THAN stop_pp percentage points of branch
    # coverage AND LESS THAN stop_directions new branch directions.  A round
    # that reaches either threshold keeps the arm going.
    stop_pp: float = 2.0
    stop_directions: int = 10
    # Saturation extension (sequential pipeline, 2026-11-04). When stop_window > 1
    # the rule above is replaced by: stop when the last stop_window rounds
    # together added fewer than max(stop_directions, stop_fraction * inventory)
    # directions, measured on the scoped inventory when one is present.
    # max_rounds == 0 means no round cap; max_wall_secs > 0 caps the fuzzing
    # wall time (checked after each round).
    stop_window: int = 1
    stop_fraction: float = 0.0
    max_wall_secs: int = 0


class Measurement(NamedTuple):
    """Branch-direction coverage of one corpus replay through default/.

    llvm-cov's summary counts branch *directions* (each site contributes its
    true and false outcome, each switch its arms), which is exactly the
    `branch_direction_coverage` metric of §3b.4.
    """
    branch_count: int
    branch_covered: int
    branch_percent: float
    inventory_hash: str
    # The same replay restricted to the files under study (manifest
    # scope_regex, e.g. transports/ + indexer.c + pack.c + odb*.c), reported
    # next to the whole-library number: {'regex', 'branch_count',
    # 'branch_covered', 'branch_percent', 'files'}.  None when no scope was
    # given.  Comparable across arms iff binary, ignore scope AND regex match.
    scoped: Optional[Dict] = None

    def as_dict(self) -> Dict:
        return dict(self._asdict())


def should_stop(prev: Measurement, cur: Measurement, protocol: Protocol) -> bool:
    """The §3a stop rule, evaluated after a fuzz round.

    *prev* is the measurement before the round (the baseline for round 1),
    *cur* the one after it.  Thresholds are exclusive: a round that adds
    exactly 2pp or exactly 10 directions has met a threshold and continues.
    """
    delta_pp = cur.branch_percent - prev.branch_percent
    new_directions = cur.branch_covered - prev.branch_covered
    return delta_pp < protocol.stop_pp and new_directions < protocol.stop_directions


def _covered(m: Measurement) -> Tuple[int, int]:
    """(covered, inventory) on the scoped inventory when present."""
    if m.scoped:
        return int(m.scoped['branch_covered']), int(m.scoped['branch_count'])
    return m.branch_covered, m.branch_count


def stop_reason(history: List[Measurement], protocol: Protocol,
                fuzz_secs: float) -> Optional[str]:
    """Stop decision after a round. *history* holds the baseline measurement
    followed by one measurement per completed round; *fuzz_secs* is the total
    fuzzing wall time so far. Returns 'saturated', 'max_rounds',
    'max_wall' or None (keep going).

    With stop_window == 1 this is the preregistered rule (should_stop) plus
    the caps. With stop_window > 1 the window rule documented on Protocol.
    """
    rounds = len(history) - 1
    if protocol.stop_window <= 1:
        if rounds >= 1 and should_stop(history[-2], history[-1], protocol):
            return 'saturated'
    elif rounds >= protocol.stop_window:
        before, after = _covered(history[-1 - protocol.stop_window]), _covered(history[-1])
        threshold = max(protocol.stop_directions,
                        int(round(protocol.stop_fraction * after[1])))
        if after[0] - before[0] < threshold:
            return 'saturated'
    if protocol.max_rounds and rounds >= protocol.max_rounds:
        return 'max_rounds'
    if protocol.max_wall_secs and fuzz_secs >= protocol.max_wall_secs:
        return 'max_wall'
    return None


# -- content-addressed staging -----------------------------------------------

HASH_PREFIX_LEN = 16


class StageResult(NamedTuple):
    new: int          # files added to the pool by this call
    duplicates: int   # files whose content was already present
    total: int        # pool size after the call


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def staged_name(digest: str, ext: str, prefix_len: int = HASH_PREFIX_LEN) -> str:
    return "%s.%s" % (digest[:prefix_len], ext)


def stage_files(src_files: List[str], pool_dir: str, ext: str) -> StageResult:
    """Copy *src_files* into *pool_dir* under content-addressed names.

    Idempotent: a file whose content is already in the pool is a no-op, so
    the pool accumulates the union of everything staged into it (committed
    seeds, then each round's queue).  AFL queue entries carry no extension,
    so the caller supplies the corpus *ext* -- downstream format detection
    keys on it.

    If two different contents ever share a name prefix (detected: the target
    name exists with different content), the full digest is used for the new
    file rather than silently reusing the neighbour's profile.
    """
    os.makedirs(pool_dir, exist_ok=True)
    new = dup = 0
    for src in src_files:
        digest = sha256_file(src)
        dest = os.path.join(pool_dir, staged_name(digest, ext))
        if os.path.exists(dest):
            if sha256_file(dest) == digest:
                dup += 1
                continue
            dest = os.path.join(pool_dir, staged_name(digest, ext, len(digest)))
            if os.path.exists(dest):
                dup += 1
                continue
        shutil.copyfile(src, dest)
        new += 1
    total = len(list_pool(pool_dir))
    return StageResult(new=new, duplicates=dup, total=total)


def list_pool(pool_dir: str) -> List[str]:
    """List seed inputs, excluding DFSan sidecars written by taint passes."""
    return sorted(os.path.join(pool_dir, f) for f in os.listdir(pool_dir)
                  if os.path.isfile(os.path.join(pool_dir, f))
                  and not f.endswith('.calcs'))


# -- llvm-cov export ---------------------------------------------------------

def run_export(binary: str, profdata: str,
               llvm_cov: str = LLVM_COV,
               ignore_regex: Optional[str] = None,
               sources: Optional[List[str]] = None) -> Dict:
    """`llvm-cov export` as parsed JSON: totals plus per-file branch regions.

    *ignore_regex* excludes matching source files (llvm-cov's
    -ignore-filename-regex) and thereby defines the coverage scope: totals
    and the inventory hash both come from the filtered view, so two numbers
    are comparable iff binary AND scope match.  The arm record stores the
    regex next to the hash for exactly that reason.

    *sources* restricts the export to those source files (llvm-cov's
    positional SOURCES).  Always filter one way or the other on a large
    target: an unfiltered export of libgit2 needs ~27 GB and 2+ minutes,
    the filtered one <1 GB and a second (measured 2026-10-21; the unfiltered
    one was OOM-killed under the 32 GB cgroup when two apps ran at once).
    """
    cmd = [llvm_cov, 'export', binary, '-instr-profile=' + profdata]
    if ignore_regex:
        cmd.append('-ignore-filename-regex=' + ignore_regex)
    if sources:
        cmd += list(sources)
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError("llvm-cov export failed: %s"
                           % proc.stderr.decode('utf-8', 'replace')[-400:])
    data: Dict = json.loads(proc.stdout)
    return data


def branch_totals(export: Dict) -> Tuple[int, int, float]:
    """(count, covered, percent) branch directions from an export."""
    totals = export['data'][0]['totals']['branches']
    count, covered = int(totals['count']), int(totals['covered'])
    percent = (100.0 * covered / count) if count else 0.0
    return count, covered, percent


def inventory_hash(export: Dict) -> str:
    """§3b.3 denominator hash: sha256 over the sorted branch-region list.

    Two coverage numbers are comparable iff their inventory hashes match.
    The key per region is (file, line_start, col_start, line_end, col_end) --
    the span fields of llvm-cov's branch region record; counts are excluded
    so the hash identifies the *build's* inventory, not any corpus.
    """
    regions = []
    for f in export['data'][0].get('files', []):
        name = f['filename']
        for b in f.get('branches', []):
            regions.append((name, int(b[0]), int(b[1]), int(b[2]), int(b[3])))
    regions.sort()
    return 'sha256:' + hashlib.sha256(
        json.dumps(regions, separators=(',', ':')).encode('utf-8')).hexdigest()


def scoped_totals(export: Dict, scope_regex: str) -> Dict:
    """Branch-direction totals over the files whose path matches
    *scope_regex*, from an export's per-file summaries (llvm-cov has an
    ignore filter but no include filter).  The regex is searched against the
    filename as llvm-cov reports it (the build's absolute path)."""
    import re
    rx = re.compile(scope_regex)
    count = covered = files = 0
    for f in export['data'][0].get('files', []):
        if not rx.search(f['filename']):
            continue
        files += 1
        b = f['summary']['branches']
        count += int(b['count'])
        covered += int(b['covered'])
    return {'regex': scope_regex, 'files': files,
            'branch_count': count, 'branch_covered': covered,
            'branch_percent': (100.0 * covered / count) if count else 0.0}


def measure(binary: str, profdata: str,
            llvm_cov: str = LLVM_COV,
            ignore_regex: Optional[str] = None,
            scope_regex: Optional[str] = None) -> Measurement:
    export = run_export(binary, profdata, llvm_cov, ignore_regex=ignore_regex)
    count, covered, percent = branch_totals(export)
    return Measurement(branch_count=count, branch_covered=covered,
                       branch_percent=percent,
                       inventory_hash=inventory_hash(export),
                       scoped=(scoped_totals(export, scope_regex)
                               if scope_regex else None))


# -- snapshots ---------------------------------------------------------------

def snapshot_dir(src: str, dest: str) -> int:
    """Copy every regular file in *src* into *dest*, preserving names.

    Used for the per-round queue/crashes/hangs snapshots that back the
    coverage-over-time curves; names are preserved because AFL encodes
    provenance in them (id:...,src:...,time:...).  Returns the file count;
    a missing source directory is 0 files, not an error (afl-fuzz creates
    crashes/ only on the first crash).
    """
    if not os.path.isdir(src):
        return 0
    os.makedirs(dest, exist_ok=True)
    n = 0
    for name in sorted(os.listdir(src)):
        p = os.path.join(src, name)
        if os.path.isfile(p):
            shutil.copyfile(p, os.path.join(dest, name))
            n += 1
    return n


def read_fuzzer_stats(out_dir: str) -> Dict[str, str]:
    """Parse afl-fuzz's fuzzer_stats into a flat dict (empty if absent)."""
    path = os.path.join(out_dir, 'default', 'fuzzer_stats')
    stats: Dict[str, str] = {}
    if not os.path.isfile(path):
        return stats
    with open(path, 'r') as f:
        for line in f:
            if ':' in line:
                key, _, value = line.partition(':')
                stats[key.strip()] = value.strip()
    return stats
