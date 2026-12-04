"""Direction inventory on the llvm-cov totals basis ("basis A").

llvm-cov's branch totals (measure.json branch_count/branch_covered) are computed per instantiation group:
functions with the same definition site (main file + first region line/col) across translation units are
one group, and a group contributes max(branches) / max(covered) over its instantiations
(CoverageSummaryInfo.cpp FunctionCoverageSummary::get(Group) + BranchCoverageInfo::merge). Folded branches
are already absent from the function-level JSON export (renderBranchRegions skips them). Harness-file
functions are excluded by the manifest ignore regex, as in run_param.py's measure.

inventory(binary, profdata, full) -> (dirs, totals) where dirs is a list of dicts, one per direction:
  gfile, gline, gcol   definition site of the group (file basename, line, col)
  func                 function base name (first instantiation's name without the TU prefix)
  file, line, col, eline, ecol, ord   branch site (file of the branch, ordinal among identical sites in the
                                       function: macro instances expanded twice in one function)
  side                 0 = true, 1 = false
  covered              union over instantiations (True if any instantiation took the direction)
  covered_max          whether the direction is counted covered under llvm-cov's max rule (see below)
  fcount               function entry count (max over instantiations); 0 = no input entered the function
  exp                  True if the branch sits in a macro expansion / non-main file of the function
Σ 1 == totals.count exactly; Σ covered_max == totals.covered exactly; Σ covered >= totals.covered
(union can exceed max when different instantiations take different sides of one branch).
"""
import json, os, re, subprocess, sys, collections
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT)
from util.paths import LLVM_BIN as LLVM, WORK_DIR  # noqa: E402
from util import run_settings  # noqa: E402
MAN = run_settings.MANIFEST

def export(binary, pd, full):
    man = json.load(open(MAN))['apps'][full]
    rx = man.get('ignore_regex') or (re.escape(full) + r'\.c$')
    j = json.loads(subprocess.run([f'{LLVM}/llvm-cov', 'export', binary, '-instr-profile=' + pd,
                                   '-ignore-filename-regex=' + rx], capture_output=True, text=True, check=True).stdout)
    return j['data'][0], re.compile(rx)

def inventory(binary, pd, full):
    return inventory_of(*export(binary, pd, full))

def weight(d):
    """Branch executions in one export: how much the profiled run did. For a single seed this tracks the size of its
    DFSan trace, which the seed's file size does not."""
    return sum(b[4] + b[5] for f in d['functions'] for b in f['branches'])

def inventory_of(d, rx):
    groups = collections.OrderedDict()
    for f in d['functions']:
        fns = f['filenames']
        if rx.search(fns[0]): continue
        r0 = [r for r in f['regions'] if r[5] == 0]
        gkey = (os.path.basename(fns[0]),) + (min((r[0], r[1]) for r in r0) if r0 else (None, None))
        # branch instances in export order; ordinal disambiguates identical sites (macro expanded twice)
        seen = collections.Counter(); recs = []
        for b in f['branches']:
            site = (os.path.basename(fns[b[6]]), b[0], b[1], b[2], b[3])
            recs.append((site + (seen[site], b[6] != 0), b[4] > 0, b[5] > 0)); seen[site] += 1
        groups.setdefault(gkey, []).append((f['name'].split(':')[-1], recs, f['count']))
    dirs = []
    for gkey, insts in groups.items():
        # llvm-cov: count = max branches over instantiations; covered = max covered over instantiations
        nmax = max(len(r) for _, r, _ in insts)
        best = max(insts, key=lambda x: sum(a + b for _, a, b in x[1]))
        cov_max_total = sum(a + b for _, a, b in best[1])
        base = max(insts, key=lambda x: len(x[1]))          # the instantiation with the most branches
        fcount = max(c for _, _, c in insts)
        union = {}
        for _, recs, _ in insts:
            for site, t, fl in recs:
                u = union.setdefault(site, [False, False]); u[0] |= t; u[1] |= fl
        bestcov = {site: (t, fl) for site, t, fl in best[1]}
        k = 0
        for site, _, _ in base[1]:
            for side in (0, 1):
                cm = bestcov.get(site, (False, False))[side] if len(best[1]) == len(base[1]) else None
                dirs.append(dict(gfile=gkey[0], gline=gkey[1], gcol=gkey[2], func=base[0], fcount=fcount, file=site[0],
                                 line=site[1], col=site[2], eline=site[3], ecol=site[4], ord=site[5], exp=site[6],
                                 side=side, covered=union[site][side], covered_max=cm))
        # when the best-covered instantiation has fewer branches than the base one, distribute its covered
        # count without site identity (rare); keep the totals exact by flagging the first cov_max_total dirs
        if len(best[1]) != len(base[1]):
            n = 0
            for x in dirs[-2 * nmax:]:
                x['covered_max'] = n < cov_max_total; n += 1
    return dirs, d['totals']['branches']

def key(x):
    return (x['gfile'], x['gline'], x['gcol'], x['file'], x['line'], x['col'], x['eline'], x['ecol'], x['ord'], x['side'])

if __name__ == '__main__':
    app = sys.argv[1]; variant = sys.argv[2] if len(sys.argv) > 2 else 'v2f'; stage = sys.argv[3] if len(sys.argv) > 3 else 'final_seq'
    full = f'tractor-{app}_flipper_test'
    B = f'{WORK_DIR}/param/{variant}/apps/{full}/default/install/bin/{full}'
    PD = f'{WORK_DIR}/arms_param/{variant}/{full}/{stage}/replay/merged.profdata'
    dirs, tot = inventory(B, PD, full)
    n = len(dirs); cm = sum(bool(x['covered_max']) for x in dirs); cu = sum(x['covered'] for x in dirs)
    ok = (n == tot['count'] and cm == tot['covered'])
    print(f"{app:9s} {variant}/{stage}: inventory {n} dirs, covered max-rule {cm}, union {cu} | llvm-cov {tot['count']}/{tot['covered']} | {'OK' if ok else 'MISMATCH'}")
