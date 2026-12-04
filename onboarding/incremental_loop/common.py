"""Shared paths, the review key and coverage lookups for the open-directions loop.

Review key (the one explain_untaken.py writes and verdict_audit.py joins on):
    (file basename, line, col, ord, dir, function)
line/col are llvm-cov's branch region start, ord is the ordinal of the site among identical file:line:col over the
whole basis-A inventory (macro instances), dir is 'T' or 'F'. Never join coverage without ord, never join DIODE on
line/col (diode_join.py does that by instruction id).
"""
import collections, glob, hashlib, json, os, sys
if os.environ.get('COMFORT_MAX_ALLOC_MB', '256') != '0':   # per-allocation cap in the DFSan allocator; COMFORT_MAX_ALLOC_MB=0 turns it off
    os.environ.setdefault('DFSAN_OPTIONS', 'max_allocation_size_mb=' + os.environ.get('COMFORT_MAX_ALLOC_MB', '256'))
if 'allocator_may_return_null=' not in os.environ.get('DFSAN_OPTIONS', ''):   # an oversized request returns NULL, as natively, instead of ending the process
    os.environ['DFSAN_OPTIONS'] = ':'.join(x for x in (os.environ.get('DFSAN_OPTIONS'), 'allocator_may_return_null=1') if x)
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import inventory  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE)); sys.path.append(ROOT)
from util.paths import WORK_DIR  # noqa: E402
AP = WORK_DIR + '/arms_param'; PARAM = WORK_DIR + '/param'
PY = sys.executable; DP = f'{ROOT}/variant'
CLOSED = ('dead', 'infeasible', 'fault_only', 'internal_only')
OPEN = ('harness_possible', 'seed_reachable')
# variant that holds each app's current account; override with LOOP_VARIANT
ACCOUNT = {'genann': 'v2m', 'tulip': 'v2m', 'binn': 'v2m6', 'binn2': 'v2m5', 'libzahl': 'v2m3', 'json-h': 'v2m4',
           'hiredis': 'v2n3'}
BASE_VARIANT = 'v2f'      # public-API-only harness


def full(app): return app if app.startswith('tractor-') else f'tractor-{app}_flipper_test'
def short(full_): return full_[len('tractor-'):-len('_flipper_test')] if full_.startswith('tractor-') else full_
def account_variant(app): return os.environ.get('LOOP_VARIANT') or ACCOUNT[short(app)]
def arm_dir(variant, app): return f'{AP}/{variant}/{full(app)}'
def binary(variant, app): return f'{PARAM}/{variant}/apps/{full(app)}/default/install/bin/{full(app)}'
def verdict_file(variant, app): return f'{arm_dir(variant, app)}/harness/untaken_verdicts_final.csv'
def variants(app): return sorted(v for v in os.listdir(AP) if os.path.isdir(f'{AP}/{v}/{full(app)}'))


def status(variant, app):
    try: return json.load(open(f'{arm_dir(variant, app)}/status.json'))
    except Exception: return {}


def harness_hash(variant, app):
    return (status(variant, app).get('build') or {}).get('harness_sha256', '')


def ext_block(variant, app):
    """Number of extension-block bytes the variant's harness reads before the payload (0 when it has none)."""
    try: return int(''.join(c for c in open(f'{arm_dir(variant, app)}/harness/final/EXT_BLOCK').read() if c.isdigit()) or 0)
    except Exception: return 0


def kstr(k): return '|'.join(str(x) for x in k)
def kparse(s):
    f, line, col, o, d, fn = s.split('|'); return (f, int(line), int(col), int(o), d, fn)
def row_key(r):
    """Key of a verdict-CSV / ledger row."""
    return (os.path.basename(r['file']), int(r['line']), int(r['col']), int(r['ord']), r['dir'], r['function'])


_inv = {}
def directions(variant, app, profdata=None):
    """{review key: covered} for one variant under *profdata* (default: its final_seq merged profile), plus the raw
    inventory dict per key in .info. ord is recomputed the way explain_untaken.py / verdict_audit.py do."""
    pd = profdata or f'{arm_dir(variant, app)}/final_seq/replay/merged.profdata'
    ck = (variant, full(app), pd, os.path.getmtime(pd))
    if ck in _inv: return _inv[ck]
    dirs, tot = inventory.inventory(binary(variant, app), pd, full(app))
    seen = collections.Counter(); so = {}
    for x in dirs:
        if x['side'] == 0:
            k = (x['file'], x['line'], x['col']); so[(k, x['func'], x['ord'])] = seen[k]; seen[k] += 1
    out = Dirs()
    for x in dirs:
        o = so[((x['file'], x['line'], x['col']), x['func'], x['ord'])]
        k = (x['file'], x['line'], x['col'], o, 'TF'[x['side']], x['func'])
        out[k] = bool(x['covered']); out.info[k] = x
    out.totals = tot
    _inv[ck] = out
    return out


class Dirs(dict):
    def __init__(self): super().__init__(); self.info = {}; self.totals = {}


def profiles(variant, app):
    """Every merged profile on disk for the variant: final corpus and stage pools ({stage name: path})."""
    a = arm_dir(variant, app); out = {}
    for p in sorted(glob.glob(f'{a}/*/replay/merged.profdata') + glob.glob(f'{a}/*/*/replay/merged.profdata')):
        out[os.path.relpath(os.path.dirname(os.path.dirname(p)), a)] = p
    return out


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]
