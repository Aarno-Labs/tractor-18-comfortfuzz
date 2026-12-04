"""Shadow evidence from coverage-driver outcome files.

load(variant, full_app) -> {(file basename, line, col, 'T'|'F'|case): {'unsat_seeds': n, 'with_repair': n,
'shadow': {site: count}, 'same_bytes': {site: bool}, 'solved': bool}} over every solver_outcomes.json under
$COMFORT_FUZZ_WORK/arms_param/<variant>/<full>/ (a2d, ingest dirs...), plus SHADOW_OUTCOMES (colon-separated extra
files).  A direction whose every unsat seed names the same shadowing site, reading the same bytes, is what the
survey and the review should treat as "probably dead, confirm the two sites"; it is still path evidence.
"""
import collections, glob, json, os, sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from util.paths import WORK_DIR  # noqa: E402

def _dir(d):
    return 'T' if d is True else 'F' if d is False else str(d)

def load(variant, full):
    files = glob.glob(f'{WORK_DIR}/arms_param/{variant}/{full}/*/solver_outcomes.json') + \
            glob.glob(f'{WORK_DIR}/arms_param/{variant}/{full}/*/*/solver_outcomes.json')
    files += [p for p in os.environ.get('SHADOW_OUTCOMES', '').split(':') if p]
    ev = {}
    for p in files:
        try: d = json.load(open(p))
        except Exception: continue
        for o in d.get('outcomes', []):
            k = (os.path.basename(o['path']), o['line'], o['col'], _dir(o['direction']))
            e = ev.setdefault(k, {'unsat_seeds': 0, 'with_repair': 0, 'shadow': collections.Counter(),
                                  'same_bytes': {}, 'solved': False, 'files': set()})
            if o['outcome'] == 'solved': e['solved'] = True; continue
            if o['outcome'] != 'unsat': continue
            sh = o.get('shadowed_by') or {}
            seeds = set(o.get('unsat_from') or []) | set(sh)
            e['unsat_seeds'] += len(seeds); e['with_repair'] += len(sh); e['files'].add(p)
            for pins in sh.values():
                for pin in pins:
                    site = pin['ppt'].split('/')[-1]
                    e['shadow'][site] += 1
                    e['same_bytes'][site] = e['same_bytes'].get(site, True) and bool(pin['same_bytes'])
                    e.setdefault('equivalent', {})[site] = e.get('equivalent', {}).get(site, True) and bool(pin.get('equivalent'))
    return ev

def lookup(ev, file, line, col, d):
    """Evidence for an llvm-cov branch (file, line, col, dir). llvm-cov's column is the start of the condition
    expression, the driver's (DFSan) column is its operator, so an exact match is tried first and then the
    driver site on the same line and direction with the smallest column at or after the llvm-cov one."""
    f = os.path.basename(file)
    e = ev.get((f, line, col, d))
    if e: return e
    c = [(k[2], v) for k, v in ev.items() if k[0] == f and k[1] == line and k[3] == d and k[2] >= col]
    return min(c, key=lambda x: x[0])[1] if c else None

def summary(e):
    """One phrase for a table cell, or '' when nothing is known."""
    if not e or not e['shadow']: return ''
    site, n = e['shadow'].most_common(1)[0]
    tag = 'all' if n == e['unsat_seeds'] else f'{n}/{e["unsat_seeds"]}'
    kind = 'same test' if e.get('equivalent', {}).get(site) else 'same bytes' if e['same_bytes'].get(site) else 'other bytes'
    return f"shadowed by {site} ({tag} unsat seeds, {kind})" + \
           ('; solved from another seed' if e['solved'] else '')
