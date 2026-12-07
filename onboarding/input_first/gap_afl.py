#!/usr/bin/env python3
"""gap_afl.py <short> <from_run> <new_run> [options]

The AFL++ step of a further round, between the replay of amend.py and the
LLM pass of phase4.py.  The entries amend.py added are single-call entries
(`harness <file> <name>`), which the main corpus never reaches.  Each gets a
short afl-fuzz campaign of its own, so that the LLM pass only has to write
inputs for what AFL++ leaves.

Nothing is run when the account of <from_run> has fewer than --min-rows (10)
harness-gap rows outside variadic functions.  An entry whose rows are mostly
in variadic functions, and the entry named `variadic`, is left to the LLM.

When it runs: an afl-clang-fast build of the sandbox harness; one afl-fuzz
per entry for --secs seconds, --par at a time, each in its own network
namespace, started from one trivial input; then every queue file is copied
to the kept inputs of <new_run> as afl-<name>-<hash>.call-<name>.  Run
`amend.py <short> <from_run> <new_run> replay` afterwards to count them.

Writes gap_afl.json ("ran": true or false) in the run's input_first/.

  --scratch DIR   write the work files and the inputs under DIR instead
  --only a,b      only these entries
  --force         run whatever the row count
  --dry-run       print the decision and stop
"""
import argparse, concurrent.futures, glob, hashlib, json, os, re, shutil, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.append(os.path.abspath(os.path.join(HERE, '..', '..')))
from util.paths import WORK_DIR  # noqa: E402
AP = WORK_DIR + '/arms_param'

ap = argparse.ArgumentParser(); ap.add_argument('short'); ap.add_argument('src'); ap.add_argument('new')
ap.add_argument('--secs', type=int, default=600); ap.add_argument('--par', type=int, default=10); ap.add_argument('--min-rows', type=int, default=10)
ap.add_argument('--scratch'); ap.add_argument('--only'); ap.add_argument('--force', action='store_true'); ap.add_argument('--dry-run', action='store_true')
A = ap.parse_args(); short, S, V = A.short, A.src, A.new; FULL = f'tractor-{short}_flipper_test'
OLD = f'{AP}/{S}/{FULL}/input_first'; IF = f'{AP}/{V}/{FULL}/input_first'; SB = f'{IF}/sandbox'
OUT = f'{A.scratch}/gap_afl' if A.scratch else f'{AP}/{V}/{FULL}/gap_afl'; BIN = f'{OUT}/afl_bin'
KEEP = f'{A.scratch}/seeds' if A.scratch else f'{IF}/phase4/seeds'; RESULT = f'{A.scratch}/gap_afl.json' if A.scratch else f'{IF}/gap_afl.json'
ENV = {**os.environ, 'AFL_NO_UI': '1', 'AFL_SKIP_CPUFREQ': '1', 'AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES': '1',
       'AFL_IGNORE_PROBLEMS': '1', 'DFSAN_OPTIONS': 'max_allocation_size_mb=256'}


def log(*x): print(time.strftime('%F %T'), 'gap_afl', V, short, *x, flush=True)
def jload(p, d=None):
    try: return json.load(open(p))
    except Exception: return d
def entries(d):
    try: return [x for x in open(f'{d}/sandbox/ENTRIES').read().split() if re.fullmatch(r'\w+', x)]
    except OSError: return []
def dictionary():
    """The AFL++ dictionary of the first run back along the chain that has one."""
    v, seen = S, set()
    while v and v not in seen:
        seen.add(v); p = f'{AP}/{v}/{FULL}/afl_s1/afl.dict'
        if os.path.exists(p): return p
        v = (jload(f'{AP}/{v}/{FULL}/input_first/phase3.json') or {}).get('from_variant')
    return None


def decide():
    """-> (entries to fuzz, record); a row belongs to the entry its gap names."""
    va = {f['name'] for f in (jload(f'{IF}/tools/api.json') or {}).get('functions', []) if f.get('variadic')}
    gaps = [(r.get('gap') or '', k.split('|')[-1] in va) for k, r in (jload(f'{OLD}/phase4.json') or {}).get('rows', {}).items() if r['status'] == 'api_gap']
    plain = sum(not v for _, v in gaps); new = [n for n in entries(IF) if n not in entries(OLD)]
    def is_va(n):
        vs = [v for g, v in gaps if g == n]; return n == 'variadic' or (bool(vs) and 2 * sum(vs) > len(vs))
    left = [n for n in new if is_va(n)]; todo = [n for n in new if n not in left]
    if A.only: todo = [n for n in todo if n in A.only.split(',')]
    run = bool(todo) and (A.force or plain >= A.min_rows)
    rec = {'from': S, 'variant': V, 'api_gap_rows': len(gaps), 'variadic_rows': len(gaps) - plain, 'other_rows': plain, 'min_rows': A.min_rows,
           'new_entries': new, 'left_to_llm_variadic': left, 'fuzzed': todo if run else [], 'ran': run, 'secs': A.secs, 'par': A.par}
    log(f"{len(gaps)} api_gap rows in {S}: {len(gaps) - plain} in variadic functions, {plain} others (threshold {A.min_rows}); "
        f"{len(new)} new entries, {len(left)} variadic ones left to the LLM {left}")
    log(f"AFL++ on {len(todo)} entries: {todo}" if run else 'no AFL++ here: ' + ('no entry to fuzz' if not todo else f'{plain} rows is under the threshold'))
    return (todo if run else []), rec


def build():
    os.makedirs(OUT, exist_ok=True); b = f'{OUT}/.build'; shutil.rmtree(b, ignore_errors=True)
    shutil.copytree(f'{SB}/src', b); shutil.copy(f'{IF}/tools/Makefile', f'{b}/Makefile')
    shutil.copy(f'{SB}/harness.c', f"{b}/{(jload(f'{IF}/setup.json') or {}).get('hname') or FULL + '.c'}")
    r = subprocess.run(['make', '-s', '-C', b, FULL], env={**os.environ, 'CC': 'afl-clang-fast', 'CXX': 'afl-clang-fast++', 'CFLAGS': '-O1 -g',
                                                           'CXXFLAGS': '-O1 -g', 'LDFLAGS': ''}, capture_output=True, text=True)
    if not os.path.exists(f'{b}/{FULL}'): sys.exit('gap_afl: AFL++ build failed:\n' + (r.stdout + r.stderr)[-3000:])
    shutil.copy(f'{b}/{FULL}', BIN); shutil.rmtree(b)
    if '__afl' not in subprocess.run(['nm', BIN], capture_output=True, text=True).stdout: sys.exit('gap_afl: no __afl symbols in the binary')
    log('build:', BIN)


def seed_for(name):
    """Write the first trivial input the entry runs on without crashing."""
    d = f'{OUT}/{name}/in'; os.makedirs(d, exist_ok=True); rc = None
    for i, body in enumerate((b'\0' * 16, b'\x01' * 16, b'A' * 16, b'\0')):
        p = f'{d}/seed.bin'; open(p, 'wb').write(body)
        try: rc = subprocess.run(['python3', f'{HERE}/netns_run.py', BIN, p, name], env=ENV, capture_output=True, timeout=20).returncode
        except subprocess.TimeoutExpired: rc = -999
        if 0 <= rc < 128: return i, rc
    return None, rc


def fuzz_one(name):
    d = f'{OUT}/{name}'
    if not os.path.exists(f'{d}/done'):
        shutil.rmtree(d, ignore_errors=True); i, rc = seed_for(name)
        if i is None: open(f'{d}/FAILED', 'w').write(f'no trivial seed survives the entry (last rc {rc})\n'); return name, {'failed': f'no seed (rc {rc})', 'queue': 0}
        cmd = ['python3', f'{HERE}/netns_run.py', 'afl-fuzz', '-i', f'{d}/in', '-o', f'{d}/out', '-V', str(A.secs), '-t', '1000+'] + (['-x', DICT] if DICT else []) \
            + ['-m', '512', '-s', '1', '--', BIN, '@@', name]
        with open(f'{d}/afl.log', 'w') as f:
            f.write('+ ' + ' '.join(cmd) + '\n'); f.flush()
            try: rc = subprocess.run(cmd, env=ENV, stdout=f, stderr=subprocess.STDOUT, timeout=A.secs + 600, cwd=d).returncode
            except subprocess.TimeoutExpired: rc = -999
        if rc == 0 and glob.glob(f'{d}/out/default/queue/id:*'): open(f'{d}/done', 'w').write('ok\n')
        else: return name, {'failed': f'afl-fuzz rc {rc}', 'queue': len(glob.glob(f'{d}/out/default/queue/id:*'))}
    st = {}
    try:
        for l in open(f'{d}/out/default/fuzzer_stats'): k, _, v = l.partition(':'); st[k.strip()] = v.strip()
    except OSError: pass
    kept = 0; os.makedirs(KEEP, exist_ok=True)
    for q in sorted(glob.glob(f'{d}/out/default/queue/id:*')):
        dst = f"{KEEP}/afl-{name}-{hashlib.sha256(open(q, 'rb').read()).hexdigest()[:16]}.call-{name}"
        if not os.path.exists(dst): shutil.copyfile(q, dst); kept += 1
    row = {'queue': len(glob.glob(f'{d}/out/default/queue/id:*')), 'seeds_added': kept, 'execs_done': st.get('execs_done'), 'saved_crashes': st.get('saved_crashes'),
           'saved_hangs': st.get('saved_hangs')}
    try: row['secs_since_last_find'] = int(st['last_update']) - int(st['last_find'])
    except Exception: pass
    return name, row


if __name__ == '__main__':
    todo, rec = decide()
    if A.dry_run: print(json.dumps(rec, indent=1)); sys.exit(0)
    if todo:
        DICT = dictionary(); rec['dictionary'] = DICT; build(); rec['entries'] = {}; t = time.time()
        log(f'fuzz: {len(todo)} entries, {A.secs} s each, {A.par} at a time, dictionary {DICT}')
        with concurrent.futures.ThreadPoolExecutor(A.par) as ex:
            for name, row in ex.map(fuzz_one, todo): rec['entries'][name] = row; log(f'  {name}: {row}')
        rec['wall_secs'] = int(time.time() - t); rec['failed'] = [n for n, r in rec['entries'].items() if r.get('failed')]
        log(f"done in {rec['wall_secs']} s: {sum(r.get('seeds_added', 0) for r in rec['entries'].values())} seeds added to {KEEP}; failed {rec['failed']}")
    os.makedirs(os.path.dirname(RESULT), exist_ok=True); json.dump(rec, open(RESULT, 'w'), indent=1)
