#!/usr/bin/env python3
"""run_seeds.py <seed file> [<seed file> ...] [--json]
Replays each seed in the account variant's coverage binary (private LLVM_PROFILE_FILE, nothing shared, nothing
taint-based) and prints, per seed, the exit status and which of the BRIEFED directions it took, by llvm-cov branch
coverage. The briefed directions come from the JSON file named by the environment variable RUN_SEEDS_TARGETS:
either a list of review keys ([file, line, col, ord, dir, function] or 'file|line|col|ord|dir|function'), or
{"app": ..., "variant": ..., "keys": [...]}. App and variant otherwise come from RUN_SEEDS_APP / RUN_SEEDS_VARIANT
(variant defaults to the app's account variant). RUN_SEEDS_TIMEOUT (seconds, default 14) bounds one run.
A seed that crashes, aborts or times out before the profile is written counts as covering nothing.

Importable (verdict_check.py, cluster_agent.py):
    run(seeds, variant, app, keys=None, timeout=14, jobs=8) -> [{seed, status, rc, timed_out, profile, covered, reached}]
        covered = set of review keys the seed took (restricted to *keys* when given); reached = briefed keys whose
        branch site the seed executed in either direction.
    covered_keys(variant, app, profdata) -> (set of covered review keys, list of every review key)
"""
import collections, concurrent.futures, json, os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common as C  # noqa: E402
import inventory     # noqa: E402  (common puts onboarding on the path)

from util.paths import LLVM_BIN as LLVM  # noqa: E402
TIMEOUT = float(os.environ.get('RUN_SEEDS_TIMEOUT', '14'))


def covered_keys(variant, app, profdata):
    """(covered review keys, all review keys) under one profile; same ordinal rule as common.directions, no cache."""
    return keys_of(inventory.inventory(C.binary(variant, app), profdata, C.full(app))[0])


def keys_of(dirs):
    """covered_keys for an inventory already made."""
    seen = collections.Counter(); so = {}
    for x in dirs:
        if x['side'] == 0:
            k = (x['file'], x['line'], x['col']); so[(k, x['func'], x['ord'])] = seen[k]; seen[k] += 1
    cov = set(); allk = []
    for x in dirs:
        k = (x['file'], x['line'], x['col'], so[((x['file'], x['line'], x['col']), x['func'], x['ord'])], 'TF'[x['side']], x['func'])
        allk.append(k)
        if x['covered']: cov.add(k)
    return cov, allk


def _no_core():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:   # same 256 MB stack as the real measure (util/runner_util._no_core_dumps), so deep-recursion seeds agree
        soft, hard = resource.getrlimit(resource.RLIMIT_STACK); want = 256 << 20
        if hard != resource.RLIM_INFINITY: want = min(want, hard)
        if soft != resource.RLIM_INFINITY and soft < want: resource.setrlimit(resource.RLIMIT_STACK, (want, hard))
    except (ValueError, OSError): pass


# every replay runs in a private loopback-only network namespace (input_first/netns_run.py): a harness that connects to
# 127.0.0.1:<port from input> must not reach real local services
_NS = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'input_first', 'netns_run.py')
NETNS = ['python3', _NS] if os.path.exists(_NS) and os.environ.get('IN_NETNS') != '1' else []


def call_arg(seed):
    """input-first single-call entries: a seed named <anything>.call-<name> is run as `harness <file> <name>`."""
    m = re.search(r'\.call-(\w+)$', seed); return [m.group(1)] if m else []


def _one(seed, variant, app, timeout):
    out = {'seed': seed, 'status': '', 'rc': None, 'timed_out': False, 'profile': False, 'covered': set()}
    if not os.path.isfile(seed): out['status'] = 'no such file'; return out
    with tempfile.TemporaryDirectory(prefix='run_seeds_') as td:
        raw = os.path.join(td, 's.profraw'); pd = os.path.join(td, 's.profdata')
        try:
            r = subprocess.run(NETNS + [C.binary(variant, app), os.path.abspath(seed)] + call_arg(seed), env={**os.environ, 'LLVM_PROFILE_FILE': raw},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, cwd=td, preexec_fn=_no_core)
            out['rc'] = r.returncode
            out['status'] = 'exit %d' % r.returncode if r.returncode >= 0 else 'killed by signal %d' % -r.returncode
        except subprocess.TimeoutExpired:
            out['timed_out'] = True; out['status'] = 'TIMEOUT after %gs' % timeout
        if not os.path.exists(raw) or os.path.getsize(raw) == 0:
            out['status'] += '; no coverage profile written (covers nothing)'; return out
        if subprocess.run([f'{LLVM}/llvm-profdata', 'merge', '-sparse', raw, '-o', pd], capture_output=True).returncode != 0:
            out['status'] += '; profile unreadable (covers nothing)'; return out
        try: out['covered'], _ = covered_keys(variant, app, pd); out['profile'] = True
        except Exception as e: out['status'] += '; llvm-cov export failed: %s' % str(e)[:80]
    return out


def run(seeds, variant, app, keys=None, timeout=None, jobs=8):
    """Replay *seeds* (paths) in the coverage binary of *variant*; see the module docstring."""
    timeout = timeout or TIMEOUT; keys = None if keys is None else {tuple(k) for k in keys}
    with concurrent.futures.ThreadPoolExecutor(max(1, min(jobs, len(seeds) or 1))) as ex:
        res = list(ex.map(lambda s: _one(s, variant, app, timeout), seeds))
    for r in res:
        if keys is not None:
            sib = {k: (k[0], k[1], k[2], k[3], 'F' if k[4] == 'T' else 'T', k[5]) for k in keys}
            r['reached'] = {k for k in keys if k in r['covered'] or sib[k] in r['covered']}
            r['covered'] = r['covered'] & keys
        else: r['reached'] = set()
    return res


def load_targets(path=None):
    """(app, variant, [review key tuples]) from RUN_SEEDS_TARGETS (or *path*) and RUN_SEEDS_APP / RUN_SEEDS_VARIANT."""
    path = path or os.environ.get('RUN_SEEDS_TARGETS'); app = os.environ.get('RUN_SEEDS_APP'); variant = os.environ.get('RUN_SEEDS_VARIANT')
    keys = []
    if path:
        d = json.load(open(path))
        if isinstance(d, dict): app = d.get('app') or app; variant = d.get('variant') or variant; d = d.get('keys') or []
        keys = [C.kparse(k) if isinstance(k, str) else (k[0], int(k[1]), int(k[2]), int(k[3]), k[4], k[5]) for k in d]
    if not app: raise SystemExit('run_seeds.py: no app (RUN_SEEDS_APP, or "app" in the RUN_SEEDS_TARGETS file)')
    return C.short(app), variant or C.account_variant(app), keys


def main():
    args = [a for a in sys.argv[1:] if a != '--json']; as_json = '--json' in sys.argv[1:]
    if not args: raise SystemExit(__doc__)
    app, variant, keys = load_targets()
    res = run(args, variant, app, keys or None)
    if as_json:
        print(json.dumps([{**r, 'covered': sorted(C.kstr(k) for k in r['covered']), 'reached': sorted(C.kstr(k) for k in r['reached'])} for r in res], indent=1)); return
    fmt = lambda k: '%s:%d:%d %s (%s)' % (k[0], k[1], k[2], k[4], k[5])
    for r in res:
        if not keys:
            print('%s: %s; %d branch directions taken (no briefed directions given)' % (r['seed'], r['status'], len(r['covered']))); continue
        print('%s: %s; takes %d of the %d briefed direction(s)%s' % (
            r['seed'], r['status'], len(r['covered']), len(keys), (': ' + ', '.join(fmt(k) for k in sorted(r['covered']))) if r['covered'] else ''))
        if r['profile']:
            other = sorted(r['reached'] - r['covered']); never = sorted(set(keys) - r['reached'])
            if other: print('    branch executed, only the other direction taken: ' + ', '.join(fmt(k) for k in other[:30]))
            if never: print('    branch not executed at all: ' + ', '.join(fmt(k) for k in never[:30]) + (' ...' if len(never) > 30 else ''))


if __name__ == '__main__':
    main()
