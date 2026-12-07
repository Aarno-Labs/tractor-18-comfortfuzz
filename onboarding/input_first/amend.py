#!/usr/bin/env python3
"""amend.py <short> <from_run> <new_run> <stage...>

The harness step of a further round.  Adds single-call entries to the harness
of <from_run> and stores the result as <new_run>.  An entry is a function the
program calls when started as `harness <file> <name>`; started with one
argument it runs as before.  The brief is amend_brief.md.  Stages, in the
order given:

  setup    copy the sandbox, tools and pristine tree of <from_run>
  llm      the model edits harness.c; src/, build.sh and check.sh are restored
           afterwards, and the build and the check are run here
  build    the new harness becomes the build of <new_run>
  replay   every input of the earlier runs is replayed on the new binary.
           Fails if a direction covered before is no longer covered.  Writes
           the merged profile, phase3.json, and a phase4.json that carries
           the account over with the harness-gap rows open again.

Run replay again after gap_afl.py: the inputs that step kept are replayed
too, and `gained` in phase3.json then lists what AFL++ took.
"""
import argparse, collections, concurrent.futures, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..')); DP = f'{ROOT}/variant'; IL = os.path.join(os.path.dirname(HERE), 'incremental_loop')
sys.path.append(ROOT)
from util.paths import LLVM_BIN as LLVM, WORK_DIR, run_cwd  # noqa: E402
from util import run_settings  # noqa: E402
AP = WORK_DIR + '/arms_param'; PARAM = WORK_DIR + '/param'
sys.path[:] = [p for p in sys.path if os.path.realpath(p or '.') != HERE]
sys.path[:0] = [IL, os.path.join(IL, 'tools')]; sys.path.append(DP)
import common as C          # noqa: E402
import llm_limit            # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument('short'); ap.add_argument('src'); ap.add_argument('new')
ap.add_argument('stages', nargs='+', choices=('setup', 'llm', 'build', 'replay'))
ap.add_argument('--model', default='claude-opus-5-5'); ap.add_argument('--effort', default='high')
ap.add_argument('--max-usd', type=float, default=5.0); ap.add_argument('--claude', default=llm_limit.CLAUDE)
ap.add_argument('--calls', help='a file describing the calls to add; default: the api_gap rows of the account of <from_run>')
ap.add_argument('--dry-run', action='store_true')
A = ap.parse_args(); short, S, V = A.short, A.src, A.new; FULL = C.full(short)
OLD = f'{AP}/{S}/{FULL}'; ARMS = f'{AP}/{V}/{FULL}'; IF = f'{ARMS}/input_first'; SB = f'{IF}/sandbox'; PR = f'{IF}/pristine'
cfg = run_settings.load()
cfg = {**{k: v for k, v in cfg['defaults'].items() if k != 'afl'}, **cfg['apps'][FULL]}


def log(*x): print(time.strftime('%H:%M:%S'), 'amend', V, short, *x, flush=True)
def jload(p, d=None):
    try: return json.load(open(p))
    except Exception: return d
def jdump(x, p): json.dump(x, open(p, 'w'), indent=1)
def sh(cmd, cwd=None, timeout=3600):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors='replace', timeout=timeout); return p.returncode, p.stdout + p.stderr
def calls():
    """The calls to add: the --calls file, else the api_gap rows of the account."""
    if A.calls: return open(A.calls).read().rstrip('\n')
    rows = (jload(f'{OLD}/input_first/phase4.json') or {}).get('rows', {}); g = collections.OrderedDict(); out = []
    for k, r in sorted(rows.items(), key=lambda x: C.kparse(x[0])):   # an unnamed gap goes by its text
        if r['status'] == 'api_gap': g.setdefault(r.get('gap') or r['why'], []).append(r)
    for name, rs in g.items():
        why = max((r['why'] for r in rs), key=len); n = '%d direction%s' % (len(rs), 's' * (len(rs) > 1))
        out.append(f'  - {name}: {why} ({n})' if rs[0].get('gap') else f'  - {why} ({n})')
    va = variadic()
    if va: out.append('  - variadic: the variadic public functions, which the harness does not call: ' + ', '.join(va))
    if not out: sys.exit(f'no api_gap rows in {OLD}/input_first/phase4.json, no variadic function left and no --calls file: nothing to add')
    return '\n'.join(out)
def variadic():
    """The variadic public functions, unless an earlier round listed them."""
    if (jload(f'{OLD}/input_first/amend.json') or {}).get('variadic_listed'): return []
    return [f['name'] for f in (jload(f'{OLD}/input_first/tools/api.json') or {}).get('functions', []) if f.get('variadic')]
def names():
    try: return [x.strip() for x in open(f'{SB}/ENTRIES').read().split() if re.fullmatch(r'\w+', x.strip())]
    except OSError: return []
def prompt(): return open(f'{HERE}/amend_brief.md').read() % {'calls': calls()}
def tree_hash(d):
    h = hashlib.sha256()
    for p in sorted(glob.glob(os.path.join(d, '**', '*'), recursive=True)):
        if os.path.isfile(p): h.update(p[len(d):].encode()); h.update(open(p, 'rb').read())
    return h.hexdigest()


def setup():
    if os.path.exists(IF): sys.exit(f'{IF} exists')
    os.makedirs(IF)
    for d in ('sandbox', 'tools', 'pristine'): shutil.copytree(f'{OLD}/input_first/{d}', f'{IF}/{d}')
    for p in [f'{SB}/build.sh', f'{SB}/check.sh', f'{PR}/build.sh', f'{PR}/check.sh', f'{IF}/tools/config.json']:
        t = open(p).read(); open(p, 'w').write(t.replace(f'/{S}/', f'/{V}/').replace(f'"variant": "{S}"', f'"variant": "{V}"'))
    shutil.copy(f'{SB}/harness.c', f'{IF}/harness.before.c')
    for f in ('setup.json',):
        s = jload(f'{OLD}/input_first/{f}') or {}; jdump({k: (v.replace(f'/{S}/', f'/{V}/') if isinstance(v, str) else v) for k, v in s.items()}, f'{IF}/{f}')
    log('sandbox copied from', S)


def llm():
    if not A.dry_run: llm_limit.require_auth(log, A.claude)
    text = prompt()
    cmd = [A.claude, '-p', text, '--output-format', 'json', '--model', A.model, '--effort', A.effort, '--no-session-persistence',
           '--max-budget-usd', str(A.max_usd), '--allowedTools', 'Read', 'Glob', 'Grep', 'Write', 'Edit',
           'Bash(./build.sh:*)', 'Bash(./check.sh:*)', 'Bash(./harness_cov:*)', 'Bash(./harness_chk:*)', 'Bash(python3:*)', 'Bash(ls:*)',
           'Bash(od:*)', 'Bash(xxd:*)', 'Bash(cat:*)', 'Bash(head:*)', 'Bash(tail:*)', 'Bash(wc:*)', 'Bash(mkdir:*)', 'Bash(cp:*)',
           'Bash(diff:*)', 'Bash(grep:*)', 'Bash(printf:*)', 'Bash(echo:*)', '--disallowedTools', 'Agent', 'Task', 'WebSearch', 'WebFetch', 'NotebookEdit']
    if A.dry_run: print('DRY: cwd', SB, '\n' + text); return
    open(f'{IF}/amend_prompt.md', 'w').write(text)
    raw, err, rc, wall, _ = llm_limit.run_cli(cmd, SB, 3600, log); open(f'{IF}/amend_result.json', 'w').write(raw or err)
    try: res = json.loads(raw)
    except Exception: res = {'is_error': True, 'result': (err or raw)[:400]}
    llm_limit.add_cost(res.get('total_cost_usd'), f'{V}/{FULL}/IF amend')
    bad = []
    if tree_hash(f'{SB}/src') != tree_hash(f'{PR}/src'): bad.append('src/'); shutil.rmtree(f'{SB}/src'); shutil.copytree(f'{PR}/src', f'{SB}/src')
    for f in ('build.sh', 'check.sh'):
        if open(f'{SB}/{f}', 'rb').read() != open(f'{PR}/{f}', 'rb').read(): bad.append(f); shutil.copy(f'{PR}/{f}', f'{SB}/{f}')
    rb, bout = sh(['./build.sh'], cwd=SB); rc2, cout = sh(['./check.sh'], cwd=SB) if rb == 0 else (1, bout)
    ok = rb == 0 and rc2 == 0 and 'RESULT: PASS' in cout
    # every new entry must at least run on an empty file
    runs = {}
    if ok:
        open(f'{IF}/empty.bin', 'w').close()
        for n in names(): runs[n] = subprocess.run([f'{SB}/harness_cov', f'{IF}/empty.bin', n], env={**os.environ, 'LLVM_PROFILE_FILE': '/dev/null'}, capture_output=True, timeout=20).returncode
    jdump({'names': names(), 'variadic_listed': True, 'model': A.model, 'cost_usd': res.get('total_cost_usd'), 'wall_secs': wall, 'reply': (res.get('result') or '')[:400],
           'reverted': bad, 'check_pass': ok, 'entry_rc_on_empty_file': runs, 'check_tail': cout[-1500:]}, f'{IF}/amend.json')
    log(f"model ${res.get('total_cost_usd')}, {wall} s; reverted {bad}; check {'PASS' if ok else 'FAIL'}; entries on an empty file {runs}")
    if not ok: sys.exit('amend: build or check failed:\n' + cout[-2000:])
    if not names(): sys.exit('amend: the model wrote no ENTRIES file')


def build():
    hn = (jload(f'{IF}/setup.json') or {}).get('hname') or FULL + '.c'; sd = cfg.get('seed_dir', 'corpus')
    for cmd in ([C.PY, f'{DP}/make_variant.py', V, FULL, '--from-variant', S, '--harness', f'{SB}/harness.c', '--harness-name', hn, '--seed-dir', sd],
                [C.PY, f'{DP}/run_param.py', V, FULL, 'build']):
        if A.dry_run: print('DRY:', ' '.join(cmd)); continue
        rc, out = sh(cmd, cwd=run_cwd()); log(' '.join(cmd[1:4]), 'rc', rc, out.strip()[-300:])
        if rc: sys.exit('amend build failed')


def _run(a):
    seed, raw = a
    try: subprocess.run([C.binary(V, short), seed] + ([m.group(1)] if (m := re.search(r'\.call-(\w+)$', seed)) else []),
                        env={**os.environ, 'LLVM_PROFILE_FILE': raw}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except subprocess.TimeoutExpired: pass
    return os.path.exists(raw) and os.path.getsize(raw) > 0


def replay():
    dirs = []; v = S   # every run back along the chain
    while v and v not in [x[0] for x in dirs]:
        dirs.append((v, [f'{AP}/{v}/{FULL}/afl_s1/corpus', f'{AP}/{v}/{FULL}/input_first/phase4/seeds']))
        v = (jload(f'{AP}/{v}/{FULL}/input_first/phase3.json') or {}).get('from_variant')
    dirs.append((V, [f'{IF}/phase4/seeds']))   # what gap_afl.py kept
    seeds = sorted(p for _, ds in dirs for d in ds for p in glob.glob(f'{d}/*') if os.path.isfile(p) and not p.endswith('.calcs'))
    out = f'{ARMS}/afl_s1/replay'; os.makedirs(out, exist_ok=True); pd = f'{out}/merged.profdata'
    with tempfile.TemporaryDirectory(prefix='amend_', dir=ARMS) as td:
        jobs = [(s, f'{td}/{i}.profraw') for i, s in enumerate(seeds)]
        with concurrent.futures.ThreadPoolExecutor(16) as ex: ok = list(ex.map(_run, jobs))
        lst = f'{td}/list'; open(lst, 'w').write('\n'.join(r for (_, r), o in zip(jobs, ok) if o) + '\n')
        r = subprocess.run([f'{LLVM}/llvm-profdata', 'merge', '-sparse', '-f', lst, '-o', pd], capture_output=True, text=True)
        if r.returncode: sys.exit('llvm-profdata merge failed: ' + r.stderr[-500:])
    new = C.directions(V, short, pd); oldacc = jload(f'{OLD}/input_first/phase4.json'); p3 = jload(f'{OLD}/input_first/phase3.json')
    was = {C.kstr(k) for k, c in C.directions(S, short, f'{OLD}/afl_s1/replay/merged.profdata').items() if c}
    was |= {k for k, r in oldacc['rows'].items() if r['status'] == 'covered'}
    now = {C.kstr(k) for k, c in new.items() if c}; lost = sorted(was - now); gained = sorted(now - was)
    log(f'replay: {len(seeds)} seeds ({sum(ok)} wrote a profile); before {len(was)}, now {len(now)}/{len(new)}; lost {len(lost)}, gained {len(gained)}')
    for k in lost[:20]: log('  LOST', k)
    missed = sorted((C.kstr(k) for k, c in new.items() if not c), key=C.kparse)
    tot = new.totals; ncov, ntot = tot.get('covered', len(now)), tot.get('count', len(new))   # macro expansions share a key
    jdump({'variant': V, 'app': FULL, 'profdata': pd, 'covered': ncov, 'total': ntot, 'missed': missed, 'from_variant': S,
           'replayed_seeds': len(seeds), 'lost': lost, 'gained': gained}, f'{IF}/phase3.json')
    rows = {}
    for k in missed:
        r = dict(oldacc['rows'].get(k) or {'status': 'unresolved', 'class': '', 'line': '', 'why': '', 'seed': '', 'diode': ''})
        if r['status'] in ('api_gap', 'unresolved', 'covered'): r.update(status='unresolved', prev=r['status'], prev_why=r['why']); r.pop('answered', None)
        else: r['answered'] = r.get('answered', 0)
        rows[k] = r
    jdump({'app': FULL, 'variant': V, 'covered_phase3': ncov, 'total': ntot, 'sessions': [], 'diode_runs': [], 'rows': rows, 'carried_from': S}, f'{IF}/phase4.json')
    log(f"account carried over: {sum(r['status'] == 'impossible' for r in rows.values())} impossible kept, {sum(r['status'] == 'unresolved' for r in rows.values())} open for the LLM pass")
    if lost: sys.exit(f'GATE FAILED: {len(lost)} direction(s) the old corpus covered are not covered on the new harness')


if __name__ == '__main__':
    for s in A.stages: {'setup': setup, 'llm': llm, 'build': build, 'replay': replay}[s]()
