#!/usr/bin/env python3
"""phase4.py <short> <variant> <stage...> [options]                       input-first phase 4, the residue
Stages, run in the order given:
  llm     one model session per batch of missed directions (residue_brief.md, read at run time). The session works in
          <IF>/phase4/s<k>/ with src/, NOTES.md, tests/, MISSED.md and ./run_seeds, writes seeds/ and account.json.
          The SCRIPT judges: every file in seeds/ is replayed on the variant's coverage binary; a direction is
          covered only by branch coverage. Covering seeds are kept in <IF>/phase4/seeds/.
  diode   ONE targeted coverage-driver run on the directions still uncovered, output under <arm>/phase4_diode/<timestamp>/.
          Seeds: for each direction the AFL++ corpus seeds that reach its branch (--diode-per-target lightest, from the
          per-seed coverage profiles of the AFL++ run), plus the phase 4 seeds. Every generated input is replayed on the
          coverage binary; a direction it takes is covered (by "diode"). Run BEFORE llm it is the DIODE stage of the
          pipeline (`phase4.py <short> <variant> diode llm report`): the LLM sessions are asked only about
          what DIODE left, and get its covering inputs in tests/. Run AFTER llm it refutes an `impossible`.
          DIODE has --diode-timeout of solving, counted from its first attempt; it stops sooner only with nothing left to try.
  report  print the account.
The account is <IF>/phase4.json: {rows: {key: {status, class, line, why, seed, diode}}}. status is one of covered,
impossible, crash, special, api_gap, unresolved; `covered` is only ever set from coverage. The harness is never edited here.
--dry-run (llm): build the first batch's work dir and print the prompt and MISSED.md, call no model.
"""
import argparse, collections, datetime, fcntl, glob, hashlib, json, multiprocessing, os, re, shutil, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..')); DP = f'{ROOT}/variant'; IL = os.path.join(os.path.dirname(HERE), 'incremental_loop')
sys.path.append(ROOT)
from util.paths import LLVM_BIN as LLVM, WORK_DIR, run_cwd  # noqa: E402
from util import launch  # noqa: E402
from util import run_settings  # noqa: E402
from util.machine import jobs as machine_jobs  # noqa: E402
AP = WORK_DIR + '/arms_param'; PARAM = WORK_DIR + '/param'
MAN = run_settings.MANIFEST
# incremental_loop/common imports onboarding/inventory.py (basis A); input_first/inventory.py has the same name
sys.path[:] = [p for p in sys.path if os.path.realpath(p or '.') != HERE]
sys.path[:0] = [IL, os.path.join(IL, 'tools')]; sys.path.append(DP)
import common as C          # noqa: E402
import run_seeds as RS      # noqa: E402
import diode_join as DJ     # noqa: E402
import verdict_check as VC  # noqa: E402  (driver_env, other_driver)
import llm_limit            # noqa: E402

CLASSES = ('dead', 'infeasible', 'fault_only', 'internal_only', 'null_check', 'cpp')
ap = argparse.ArgumentParser(usage='phase4.py <short> <variant> <stage...> [options]')
ap.add_argument('short'); ap.add_argument('variant'); ap.add_argument('stages', nargs='+', choices=('llm', 'diode', 'diode-import', 'report'))
ap.add_argument('--model', default='claude-opus-5-5')
ap.add_argument('--effort', default='high')
ap.add_argument('--batch', type=int, default=70, help='llm: directions per session (whole functions, split only above this)')
ap.add_argument('--max-usd-per-session', type=float, default=8.0)
ap.add_argument('--claude', default=llm_limit.CLAUDE)
ap.add_argument('--diode-timeout', type=int, default=3600); ap.add_argument('--diode-attempts', type=int, default=20000)
ap.add_argument('--diode-jobs', type=int, default=machine_jobs(6), help='diode: parallel ingest drivers for seeds without a trace')
ap.add_argument('--diode-max-seeds', type=int, default=0, help='diode: use at most this many seeds (even sample); 0 = all')
ap.add_argument('--diode-trace-gb', type=float, default=15, help='diode: stop tracing seeds once the pool traces reach this size; untraced seeds are left out')
ap.add_argument('--diode-keep-traces', action='store_true', help='diode: keep the seed traces in the cache after the run')
ap.add_argument('--diode-seeds', type=int, default=5, help='diode: failing seeds after which a direction is set aside; set-aside attempts are retried, with the limit doubled, once the queue is empty')
ap.add_argument('--diode-instances', type=int, default=2, help='diode: occurrences of a target tried per seed')
ap.add_argument('--diode-per-target', type=int, default=10, help='diode: AFL++ seeds traced per direction, the lightest runs that reach its branch (0 = the whole pool)')
ap.add_argument('--index-jobs', type=int, default=machine_jobs(8))
ap.add_argument('--diode-attempt-jobs', type=int, default=machine_jobs(6), help='diode: attempts run at once')
ap.add_argument('--reopen', default='', help='llm: comma-separated statuses whose rows are asked again (for example api_gap,special)')
ap.add_argument('--dry-run', action='store_true')
A = ap.parse_args()
short, V = A.short, A.variant; FULL = C.full(short)
ARMS = f'{AP}/{V}/{FULL}'; IF = f'{ARMS}/input_first'; SB = f'{IF}/sandbox'; P4 = f'{IF}/phase4'; KEEP = f'{P4}/seeds'
AFL = f'{ARMS}/afl_s1'; PD = f'{AFL}/replay/merged.profdata'; ACCOUNT = f'{IF}/phase4.json'


def log(*x): print(time.strftime('%H:%M:%S'), 'phase4', V, short, *x, flush=True)
def jload(p, default=None):
    try: return json.load(open(p))
    except Exception: return default
def jdump(x, p):
    json.dump(x, open(p + '.tmp', 'w'), indent=1); os.replace(p + '.tmp', p)
def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def other(ks):
    f, line, col, o, d, fn = ks.split('|'); return '|'.join((f, line, col, o, 'F' if d == 'T' else 'T', fn))


def account():
    """Load the account, or start it from the phase 3 readout (every missed direction unresolved)."""
    acc = jload(ACCOUNT)
    if acc: return acc
    p3 = jload(f'{IF}/phase3.json') or sys.exit(f'no {IF}/phase3.json: run driver.py {short} {V} phase3 first')
    return {'app': FULL, 'variant': V, 'covered_phase3': p3['covered'], 'total': p3['total'], 'sessions': [], 'diode_runs': [],
            'rows': {k: {'status': 'unresolved', 'class': '', 'line': '', 'why': '', 'seed': '', 'diode': ''} for k in p3['missed']}}


def keep(seed):
    m = re.search(r'\.call-\w+$', seed); os.makedirs(KEEP, exist_ok=True); dst = f'{KEEP}/{sha(seed)[:16]}' + (m.group(0) if m else '.bin')
    if not os.path.exists(dst): shutil.copyfile(seed, dst)
    return dst


def judge_seeds(acc, seeds, by):
    """Replay *seeds* on the coverage binary; every account row one of them takes becomes covered. -> keys newly covered."""
    todo = [k for k, r in acc['rows'].items() if r['status'] != 'covered']
    if not seeds or not todo: return []
    new = []
    for r in RS.run(seeds, V, short, keys=[C.kparse(k) for k in todo]):
        for k in sorted(C.kstr(x) for x in r['covered']):
            row = acc['rows'][k]
            if row['status'] == 'covered': continue
            row.update(status='covered', seed=keep(r['seed']), by=by, claimed=({'class': row['class'], 'line': row['line']} if row['class'] else None))
            new.append(k)
    return new


# ---------------------------------------------------------------- llm
def states():
    """key -> what the AFL++ corpus does at the branch."""
    d = C.directions(V, short, PD); fn_hit = collections.Counter()
    for k, c in d.items(): fn_hit[k[5]] += bool(c)
    return {C.kstr(k): 'other side taken' if d.get(C.kparse(other(C.kstr(k)))) else 'not executed' if fn_hit[k[5]] else 'function not entered'
            for k, c in d.items() if not c}


def batches(keys):
    """Whole functions per session, in source order; a function larger than --batch is split."""
    byf = collections.OrderedDict()
    for k in sorted(keys, key=C.kparse): byf.setdefault(k.split('|')[5], []).append(k)
    out = [[]]
    for ks in byf.values():
        for i in range(0, len(ks), A.batch):
            part = ks[i:i + A.batch]
            if out[-1] and len(out[-1]) + len(part) > A.batch: out.append([])
            out[-1] += part
    return [b for b in out if b]


def missed_md(keys, st):
    src = {}; T = [f'# Missed directions: {len(keys)}', '']
    fn = None
    for k in keys:
        f, line, col, o, d, func = k.split('|')
        if f not in src:
            p = f'{SB}/src/{f}'; src[f] = open(p, errors='replace').read().split('\n') if os.path.exists(p) else []
        if func != fn: fn = func; T += [f'## {func}', '']
        text = src[f][int(line) - 1].strip() if 0 < int(line) <= len(src[f]) else '?'
        T.append(f"- `{k}`  want {'true' if d == 'T' else 'false'}; corpus: {st.get(k, '?')}\n      {f}:{line}: `{text}`")
    return '\n'.join(T) + '\n'


def work_dir(n, keys, st):
    wd = f'{P4}/s{n}'; shutil.rmtree(wd, ignore_errors=True); os.makedirs(wd)
    shutil.copytree(f'{SB}/src', f'{wd}/src'); shutil.copy(f'{SB}/harness.c', f'{wd}/src/harness.c')
    shutil.copytree(f'{SB}/tests', f'{wd}/tests')
    for f in ('NOTES.md', 'mkseeds.py'):
        if os.path.exists(f'{SB}/{f}'): shutil.copy(f'{SB}/{f}', wd)
    for d in ('seeds', 'try'): os.makedirs(f'{wd}/{d}')
    for p in sorted({r['seed'] for r in (jload(ACCOUNT) or {'rows': {}})['rows'].values() if r.get('by') == 'diode' and os.path.isfile(r.get('seed') or '')}):
        shutil.copyfile(p, f'{wd}/tests/diode_{os.path.basename(p)}')      # inputs DIODE generated that take a direction AFL++ missed
    open(f'{wd}/MISSED.md', 'w').write(missed_md(keys, st))
    tg = f'{P4}/s{n}.targets.json'; jdump({'app': short, 'variant': V, 'keys': keys}, tg)     # outside the work dir
    open(f'{wd}/run_seeds', 'w').write('#!/bin/bash\n# replay input files; prints which listed directions each takes (branch coverage)\n'
                                       f'RUN_SEEDS_APP={short} RUN_SEEDS_VARIANT={V} RUN_SEEDS_TARGETS={tg} exec {C.PY} {IL}/tools/run_seeds.py "$@"\n')
    os.chmod(f'{wd}/run_seeds', 0o755)
    return wd


def prompt(keys, wd):
    mk = ', and mkseeds.py, the script that wrote them' if os.path.exists(f'{wd}/mkseeds.py') else ''
    calls = (jload(f'{IF}/amend.json') or {}).get('names') or []
    extra = ('\n- single calls  the harness also has separate single-call entries (NOTES.md gives their byte layouts): '
             + ', '.join(calls) + '.\n                A file named <anything>.call-<name> is replayed by ./run_seeds as `harness <file> <name>`') if calls else ''
    return open(f'{HERE}/residue_brief.md').read() % {'n': len(keys), 'mkseeds': mk + extra}


def claude_cmd(text):
    return [A.claude, '-p', text, '--output-format', 'json', '--model', A.model, '--effort', A.effort,
            '--no-session-persistence', '--max-budget-usd', str(A.max_usd_per_session),
            '--allowedTools', 'Read', 'Glob', 'Grep', 'Write', 'Edit', 'Bash(./run_seeds:*)', 'Bash(python3:*)',
            'Bash(ls:*)', 'Bash(od:*)', 'Bash(xxd:*)', 'Bash(cat:*)', 'Bash(head:*)', 'Bash(tail:*)', 'Bash(wc:*)',
            'Bash(mkdir:*)', 'Bash(cp:*)', 'Bash(diff:*)', 'Bash(grep:*)', 'Bash(printf:*)', 'Bash(echo:*)',
            '--disallowedTools', 'Agent', 'Task', 'WebSearch', 'WebFetch', 'NotebookEdit']


def read_answers(wd, keys):
    j = jload(f'{wd}/account.json') or []
    if isinstance(j, dict): j = j.get('rows') or j.get('answers') or [j]
    return {a['key']: a for a in j if isinstance(a, dict) and a.get('key') in keys}


def llm():
    acc = account()
    for r in acc['rows'].values():
        if r['status'] in A.reopen.split(',') and r['status'] not in ('covered', 'unresolved'):
            r.update(prev=r['status'], prev_why=r['why'], status='unresolved', why=''); r.pop('answered', None); r.pop('gap', None)
    todo = [k for k, r in acc['rows'].items() if r['status'] == 'unresolved' and not r.get('answered')]
    if not todo: log('llm: no unanswered direction'); return
    why = None if A.dry_run else llm_limit.auth_problem(A.claude)
    if why: log(f'llm: SKIPPED, {len(todo)} direction(s) left unresolved:', why); return
    st = states(); bs = batches(todo)
    log(f"llm: {len(todo)} direction(s) in {len(bs)} session(s), model {A.model}, effort {A.effort}, cap ${A.max_usd_per_session}/session")
    for n, keys in enumerate(bs, len(acc['sessions']) + 1):
        wd = work_dir(n, keys, st); text = prompt(keys, wd); open(f'{P4}/s{n}.prompt.md', 'w').write(text)
        if A.dry_run:
            print(f'DRY: session {n}, {len(keys)} directions, work dir {wd}\n+ ' + ' '.join(x if x != text else '<prompt>' for x in claude_cmd(text)))
            print('-' * 30 + ' prompt\n' + text + '-' * 30 + f' MISSED.md\n' + open(f'{wd}/MISSED.md').read()); return
        if llm_limit.over_budget(log, FULL, V): log('llm: app budget reached, stopping before session', n); break
        raw, err, rc, wall, retries = llm_limit.run_cli(claude_cmd(text), wd, 7200, log)
        open(f'{P4}/s{n}.result.json', 'w').write(raw or err)
        try: res = json.loads(raw)
        except Exception: res = {'is_error': True, 'result': (err or raw)[:500]}
        cost = res.get('total_cost_usd'); llm_limit.add_cost(cost, f'{V}/{FULL}/IF p4 s{n}')
        new = judge_seeds(acc, sorted(p for p in glob.glob(f'{wd}/seeds/*') if os.path.isfile(p)), f'llm s{n}')
        ans = read_answers(wd, keys); c = collections.Counter()
        for k in keys:
            r = acc['rows'][k]; a = ans.get(k) or {}; r['answered'] = n
            if r['status'] == 'covered': c['covered'] += 1; continue
            why = ' '.join(str(a.get('why', '')).split())[:1500]
            if a.get('answer') == 'impossible' and a.get('class') in CLASSES and a.get('line'):
                r.update(status='impossible', **{'class': a['class']}, line=str(a['line']), why=why)
            elif a.get('answer') == 'api_gap': r.update(status='api_gap', why=why, gap=re.sub(r'\W+', '_', str(a.get('gap') or '').strip().lower())[:40])
            elif a.get('answer') == 'special': r.update(status='special', why=why)
            elif a.get('answer') == 'crash':
                sp = os.path.join(wd, str(a.get('seed') or '')); r.update(status='crash', why=why, seed=keep(sp) if os.path.isfile(sp) else '')
            else:
                note = {'seed': f"claimed seed {a.get('seed')} does not take the direction when replayed",
                        'impossible': 'impossible without a valid class or proving line', None: 'no answer'}.get(a.get('answer'), '')
                r.update(status='unresolved', why='; '.join(x for x in (note, why) if x))
            c[r['status'] + (':' + r['class'] if r['class'] else '')] += 1
        acc['sessions'].append({'n': n, 'model': A.model, 'effort': A.effort, 'directions': len(keys), 'cost_usd': cost, 'wall_secs': wall,
                                'turns': res.get('num_turns'), 'is_error': bool(res.get('is_error')), 'reply': (res.get('result') or '')[:400],
                                'results': dict(c), 'date': time.strftime('%Y-%m-%d %H:%M')})
        jdump(acc, ACCOUNT); log(f'session {n}: ${cost}, {wall} s, seeds covering {len(new)} direction(s); {dict(c)}')
        if res.get('is_error') and not cost: log('llm: the model call failed outright, stopping'); break


# ---------------------------------------------------------------- diode
def diode_targets(rows):
    """Uncovered account rows -> the DFSan (instruction id, direction) pairs that are those rows (diode_join id map)."""
    want = {C.kparse(k): k for k in rows}; tg = {}
    for inst, ents in DJ.build_map(V, FULL).items():
        for e in ents:
            for dk, tf in e['dirs'].items():
                k = want.get((e['file'], e['line'], e['col'], e['ord'], tf, e['function']))
                if k: tg[(inst, True if dk == 'true' else False if dk == 'false' else None if dk == 'default' else int(dk))] = k
    return tg


TRACES = lambda: f'{ARMS}/phase4_diode/calcs'      # this variant's DFSan traces, kept between runs (ids are per build)


def diode_keep_traces(pool):
    os.makedirs(TRACES(), exist_ok=True)
    for f in os.listdir(pool):
        if f.endswith('.calcs') and not os.path.exists(f'{TRACES()}/{f}'): os.link(f'{pool}/{f}', f'{TRACES()}/{f}')


def diode_whole(p):
    """False for a trace cut off by a kill (the file must end with the closing brace)."""
    n = os.path.getsize(p)
    if n < 2: return False
    sys.path.append(ROOT)
    from util.gz_json import json_file_complete
    return json_file_complete(p)


def diode_pool(pool, cfg, env, afl_only=False, only=None):   # only: seed file names to take (afl_then_diode.py index), None = all
    """Hard-link the seeds into *pool* with this variant's traces; seeds without one are traced by ingest-only
    drivers in parallel (the main driver traces one seed at a time). Seeds: the AFL++ pool or corpus and the phase 4
    seeds of this variant and of every variant it was amended from. Single-call seeds (*.call-<name>) are left out."""
    v = V; seen = []
    while v and v not in seen:
        seen.append(v); a = f'{AP}/{v}/{FULL}'
        for sd in ([f'{a}/afl_s1/corpus'] if afl_only else ([f'{a}/pool_afl'] if os.path.isdir(f'{a}/pool_afl') else [f'{a}/afl_s1/corpus']) + [f'{a}/input_first/phase4/seeds']):
            for f in sorted(os.listdir(sd)) if os.path.isdir(sd) else []:
                if f.endswith('.calcs') and v != V: continue
                if re.search(r'\.call-\w+$', f) or not os.path.isfile(f'{sd}/{f}') or os.path.exists(f'{pool}/{f}'): continue
                if only is not None and f not in only and not sd.endswith('/phase4/seeds'): continue
                os.link(f'{sd}/{f}', f'{pool}/{f}')
        v = None if afl_only else (jload(f'{AP}/{v}/{FULL}/input_first/phase3.json') or {}).get('from_variant')   # afl_only (afl_then_diode.py): this variant's AFL++ corpus and nothing else
    for f in os.listdir(TRACES()) if os.path.isdir(TRACES()) else []:
        if os.path.exists(f'{pool}/{f[:-6]}') and not os.path.exists(f'{pool}/{f}'): os.link(f'{TRACES()}/{f}', f'{pool}/{f}')
    seeds = sorted(f for f in os.listdir(pool) if not f.endswith('.calcs'))
    if A.diode_max_seeds and len(seeds) > A.diode_max_seeds:        # an even sample of the sorted pool
        keepers = {seeds[i * len(seeds) // A.diode_max_seeds] for i in range(A.diode_max_seeds)}
        for f in seeds:
            if f not in keepers:
                os.unlink(f'{pool}/{f}')
                if os.path.exists(f'{pool}/{f}.calcs'): os.unlink(f'{pool}/{f}.calcs')
        log(f'diode: pool sampled, {len(keepers)} of {len(seeds)} seeds'); seeds = sorted(keepers)
    tsize = lambda d: sum(e.stat().st_size for e in os.scandir(d) if e.name.endswith('.calcs'))
    todo = sorted((f for f in seeds if not os.path.exists(f'{pool}/{f}.calcs')), key=lambda f: (os.path.getsize(f'{pool}/{f}'), f))
    room = A.diode_trace_gb * 1e9 - tsize(pool)                    # traces of loop-heavy apps run to tens of MB each
    if todo and room > 0:
        root = f'{os.path.dirname(pool)}/ingest'; t0 = time.time(); k = min(A.diode_jobs, len(todo)); dirs = [f'{root}/s{i}' for i in range(k)]
        log(f'diode: tracing up to {len(todo)} of {len(seeds)} seeds (smallest first, {room / 1e9:.0f} GB of traces) with {k} ingest drivers')
        procs = []
        for i, d in enumerate(dirs):
            os.makedirs(d)
            for f in todo[i::k]: os.link(f'{pool}/{f}', f'{d}/{f}')
            procs.append(launch.start([C.PY, f'{ROOT}/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'], '--instance', 'default',
                                           '-o', f'{root}/o{i}', '--max-attempts', '0', '--max-rounds', '1', '-s', d, '--site-identity', 'id', '--run-retries', '1'],
                                          stdout=open(f'{root}/ingest_s{i}.log', 'w'), stderr=subprocess.STDOUT, env=env, cwd=run_cwd()))
        while any(p.poll() is None for p in procs):
            time.sleep(10)
            why = 'time' if time.time() - t0 > A.diode_timeout else 'size' if sum(tsize(d) for d in dirs) > room else None
            if why:
                log(f'diode: tracing stopped on {why}')
                for p in procs:
                    if p.poll() is None: launch.stop(p)
        for d in dirs:
            for f in os.listdir(d):
                if f.endswith('.calcs') and not os.path.exists(f'{pool}/{f}') and diode_whole(f'{d}/{f}'): os.link(f'{d}/{f}', f'{pool}/{f}')
        shutil.rmtree(root, ignore_errors=True)
        diode_keep_traces(pool)
        log(f"diode: traced {sum(os.path.exists(f'{pool}/{f}.calcs') for f in todo)} of {len(todo)} in {time.time() - t0:.0f} s")
    for f in seeds:                                                # the main driver would trace these one at a time
        if os.path.exists(f'{pool}/{f}.calcs') and not diode_whole(f'{pool}/{f}.calcs'): os.unlink(f'{pool}/{f}.calcs')   # cut-off trace: the driver would retrace it
        if not os.path.exists(f'{pool}/{f}.calcs'): os.unlink(f'{pool}/{f}')
    seeds = [f for f in seeds if os.path.exists(f'{pool}/{f}')]
    jdump(seeds, f'{os.path.dirname(pool)}/traced.json')            # diode_untried: the pool itself goes when the run ends
    log(f'diode: pool {len(seeds)} traced seeds, {tsize(pool) / 1e9:.1f} GB of traces')
    return len(seeds)


SIB = {}      # index workers: row (key tuple) -> the other side of its branch
def _reach(name):
    """One corpus seed, from the profile the AFL++ run stored for it: the missed rows whose branch it executes (it takes
    the other side) and the weight of its run (inventory.weight)."""
    raw = f'{AFL}/replay/{name}.profraw'
    if not os.path.exists(raw) or not os.path.getsize(raw): return name, None, 0
    with tempfile.TemporaryDirectory(prefix='p4_index_') as td:
        if subprocess.run([f'{LLVM}/llvm-profdata', 'merge', '-sparse', raw, '-o', f'{td}/p'], capture_output=True).returncode: return name, None, 0
        try:
            d, rx = RS.inventory.export(C.binary(V, short), f'{td}/p', FULL)
            cov, _ = RS.keys_of(RS.inventory.inventory_of(d, rx)[0])
        except Exception: return name, None, 0
    return name, [C.kstr(k) for k, sib in SIB.items() if sib in cov], RS.inventory.weight(d)


INDEX = f'{ARMS}/afl_then_diode/index.json'      # one per app: afl_then_diode.py and the diode stage here share it


def diode_index(rows=None, jobs=None):
    """The seed index (INDEX): for every direction AFL++ missed (*rows*, default the phase 3 list), the corpus seeds
    that reach its branch (they take the other side), lightest run first. Read from the per-seed profiles the AFL++
    run stored (afl_s1/replay); nothing is rerun. Built again when the corpus, its profile files (size and time) or
    the rows are not the ones it was built from. None when no seed has a profile (an amended variant).
    Lightest, not smallest: a seed's weight is the number of branch executions of its run, which is what
    the size of its DFSan trace follows. By file size, the ten smallest seeds of a loop-heavy row were 200-byte files with
    70-450 MB traces (bzip2 47 seeds, hiredis 9) that held over 90% of the trace bytes."""
    path = INDEX; os.makedirs(os.path.dirname(path), exist_ok=True)
    if rows is None: rows = (jload(f'{IF}/phase3.json') or {}).get('missed') or []
    seeds = sorted(f for f in os.listdir(f'{AFL}/corpus') if os.path.isfile(f'{AFL}/corpus/{f}') and not f.endswith('.calcs')) if os.path.isdir(f'{AFL}/corpus') else []
    key = index_key(rows, seeds); j = jload(path)
    if j and j.get('key') == key: return j['reach'] if j['seeds'] > j['no_profile'] else None
    SIB.clear()
    for k in rows: SIB[C.kparse(k)] = C.kparse(other(k))
    reach = collections.defaultdict(list); weight = {}; bad = 0; t0 = time.time()
    with multiprocessing.Pool(jobs or A.index_jobs) as mp:
        for name, ks, w in mp.imap_unordered(_reach, seeds, chunksize=32):
            if ks is None: bad += 1; continue
            weight[name] = w
            for k in ks: reach[k].append(name)
    size = {f: os.path.getsize(f'{AFL}/corpus/{f}') for f in seeds}
    for k in reach: reach[k].sort(key=lambda f: (weight[f], size[f], f))
    jdump({'key': key, 'seeds': len(seeds), 'no_profile': bad, 'missed': len(rows), 'weight': weight, 'reach': reach}, path)
    log(f'diode: index of {len(seeds)} AFL++ seeds ({bad} without a profile) in {time.time() - t0:.0f} s; {len(reach)} of {len(rows)} missed direction(s) are reached by a seed')
    return reach if len(seeds) > bad else None


def index_key(rows, seeds):
    """What the index was built from: the rows, the seed names and each seed's profile file. Every profile of one
    binary has the same size, so the file time is what shows a replay that was measured again."""
    def prof(f):
        try: st = os.stat(f'{AFL}/replay/{f}.profraw'); return st.st_size, st.st_mtime_ns
        except OSError: return 0, 0
    return hashlib.sha1(json.dumps(['weight', sorted(rows), [(f,) + prof(f) for f in seeds]]).encode()).hexdigest()


def diode_chosen(rows, reach, n):
    """The AFL++ seed names to trace: the *n* lightest per row. None (= the whole pool) without an index."""
    if reach is None: return None
    return set(f for k in rows for f in reach.get(k, [])[:n])


def diode_tried(out, tg):
    """Attempts per account row, read from the driver log (a run stopped at the time cap never writes its outcomes file)."""
    by = {(i, str(d)): k for (i, d), k in tg.items()}; tried = collections.Counter()
    with open(f'{out}/driver.log', errors='replace') as f:
        for ln in f:
            m = re.search(r' attempt \d+: \S+#(\d+) => (\S+) ', ln)
            k = m and by.get((int(m.group(1)), m.group(2)))
            if k: tried[k] += 1
    return tried


def diode_untried(out, tg, reach):
    """Why a row with a DFSan id got no attempt, as a function row -> (account text, results key). From three records:
    *reach* (row -> the seeds whose coverage profile reaches its branch; None when there is no index), the pool
    (<out>/traced.json: the seeds that got a trace) and the driver log (each target's first appearance in a trace).
    The record is complete once the driver has planned the whole pool ('Round 1'); a run stopped before that
    has none."""
    by = {(i, str(d)): k for (i, d), k in tg.items()}; seen = {}; traced = jload(f'{out}/traced.json'); planned = False
    with open(f'{out}/driver.log', errors='replace') as f:
        for ln in f:
            planned = planned or 'Round 1 (global queue)' in ln
            m = re.search(r' target \S+#(\d+) => (\S+) in a trace at prefix (\d+) ', ln)
            k = m and by.get((int(m.group(1)), m.group(2)))
            if k: seen[k] = min(int(m.group(3)), seen.get(k, 1 << 62))
    traced = set(traced) if traced is not None and planned else None

    def why(k):
        if k in seen: return f'not tried: a trace has the condition on input at prefix {seen[k]}, no attempt was made', 'not tried, condition in a trace'
        if reach is not None and not reach.get(k): return 'not tried: no seed with a coverage profile reaches the branch', 'not tried, no seed reaches the branch'
        if traced is None: return 'not tried: the run kept no record of why', 'not tried, no record'
        if reach is None: return 'not tried: no trace has an input-dependent condition there', 'not tried, condition not on input'
        if not traced.intersection(reach[k]): return f'not tried: {len(reach[k])} seed(s) reach the branch, none of them got a trace', 'not tried, seeds not traced'
        return 'not tried: a traced seed reaches the branch, its condition is not input-dependent there', 'not tried, condition not on input'
    return why


def diode():
    """DIODE attempts only the uncovered rows, from the seeds that reach one, with divergence repair: the solver pins the path
    until the row is taken or the path is unsat. Every generated input is replayed on the coverage binary; a row it takes
    is covered. Before any LLM session this is the DIODE stage (mode `first`), after one a refutation run (mode `refute`)."""
    acc = account(); rows = [k for k, r in acc['rows'].items() if r['status'] != 'covered']
    if not rows: log('diode: nothing uncovered'); return
    cx = argparse.Namespace(variant=V, app=short, full=FULL)
    pid = VC.other_driver(cx)
    if pid: sys.exit(f'diode: another driver / chain (pid {pid}) is running on {V}/{FULL}')
    man = json.load(open(MAN)); cfg = man['apps'][FULL]; d = {**man['defaults']['diode'], **cfg.get('diode', {})}
    build = f'{PARAM}/{V}/apps/{FULL}/default/build/{FULL}'; src = cfg['cert_sources'][0]
    cov_src = sorted(glob.glob(os.path.join(build, src)))[0] if '*' in src else os.path.join(build, src)
    out = f"{ARMS}/phase4_diode/{datetime.datetime.now().strftime('%Y-%m-%d_%H%M%S')}"; pool = f'{out}/seedpool'
    tg = diode_targets(rows); mapped = set(tg.values()); env, tc = VC.driver_env(cx)
    cmd = [C.PY, f'{ROOT}/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'], '--instance', 'default',
           '--max-prefix', str(d['max_prefix']), '--max-attempts', str(A.diode_attempts), '--solver-timeout', str(d['solver_timeout']),
           '--round-attempts', '200', '--cov-binary', C.binary(V, short), '--cov-profdata', PD, '--cov-source', cov_src,
           '--llvm-cov', f'{LLVM}/llvm-cov', '--site-identity', 'id', '-s', pool, '-o', f'{out}/gen',
           '--target-file', f'{out}/targets.json', '--harvest-divergent', '--global-top-down',
           '--unsat-defer', str(A.diode_seeds), '--first-pass-once', '--deep-once', '--unsat-defer-retry', '--attempt-jobs', str(A.diode_attempt_jobs), '--max-instances-per-site', str(A.diode_instances),
           '--attempt-timeout', str(tc.get('attempt_timeout') or 120),
           '--save-outcomes', f'{out}/solver_outcomes.json', '--report-json', f'{out}/driver_report.json']
    cmd += VC.APP_DRIVER_ARGS.get(FULL, []); mode = 'refute' if acc['sessions'] or acc.get('carried_from') else 'first'
    if A.dry_run: print(f'DRY: {len(rows)} uncovered row(s), {len(mapped)} with a DFSan id ({len(tg)} targets)\n+ ' + ' '.join(cmd)); return
    os.makedirs(pool); os.makedirs(f'{out}/gen')
    jdump({'targets': [[i, dr] for i, dr in sorted(tg, key=str)], 'rows': {f'{i}:{dr}': k for (i, dr), k in tg.items()}}, f'{out}/targets.json')
    reach = diode_index() if A.diode_per_target else None
    if A.diode_per_target and reach is None: log('diode: no per-seed profiles to choose seeds from, taking the whole pool')
    only = diode_chosen(rows, reach, A.diode_per_target)
    if only is not None: log(f'diode: {len(only)} AFL++ seed(s) chosen, the {A.diode_per_target} lightest that reach each uncovered row')
    t0 = time.time(); n = diode_pool(pool, cfg, env, only=only); t1 = time.time()
    log(f'diode ({mode}): {len(rows)} uncovered row(s), {len(mapped)} with a DFSan id, {n} seeds, max {A.diode_attempts} attempts, {A.diode_timeout} s of solving -> {out}')
    with open(f'{out}/driver.log', 'w') as lg:
        lg.write('+ ' + ' '.join(cmd) + '\n'); lg.flush()
        p = launch.start(cmd, stdout=lg, stderr=subprocess.STDOUT, env=env, cwd=run_cwd())
        # the solving clock starts at the driver's first attempt; the reading has the same cap of its own
        ta = None; seen = open(f'{out}/driver.log', errors='replace')
        while True:
            try: rc = p.wait(timeout=10); to = False; break
            except subprocess.TimeoutExpired: pass
            if ta is None and any(' attempt 1: ' in ln for ln in seen): ta = time.time()
            if time.time() - (ta or t1) > A.diode_timeout: launch.stop(p); rc = -9; to = True; break
    t2 = time.time(); ta = ta or t2
    subprocess.run(['pkill', '-9', '-f', f'{PARAM}/{V}/apps/{FULL}/default/install/bin/{FULL} /tmp/attempt_'])   # attempts run in their own groups
    for f in glob.glob(f'{PARAM}/{V}/apps/{FULL}/default/analysis/tmp*.MUTATEDFILE*'): os.unlink(f)
    if A.diode_keep_traces: diode_keep_traces(pool)             # default: the traces go once the run ends (tens of GB per app)
    else: shutil.rmtree(TRACES(), ignore_errors=True)
    shutil.rmtree(pool, ignore_errors=True)
    for f in glob.glob(f'{out}/gen/**/*.calcs', recursive=True): os.unlink(f)
    gen = sorted(os.path.join(out, 'gen', f) for f in os.listdir(f'{out}/gen') if not f.endswith('.calcs') and os.path.isfile(os.path.join(out, 'gen', f)))
    acc = account()                                # re-read: the run is long, another stage may have written
    refuted = judge_seeds(acc, gen, 'diode')
    for k in refuted: acc['rows'][k]['diode'] = 'refuted: a generated input takes the direction' if acc['rows'][k].get('claimed') else 'solved: a generated input takes the direction'
    tried = diode_tried(out, tg)
    if reach is not None:          # the pool also holds the seeds this account kept: one that covers a row's other side reaches the row's branch
        kept = {k: os.path.basename(r['seed']) for k, r in acc['rows'].items() if r['status'] == 'covered' and r['seed']}
        reach = {k: reach.get(k, []) + ([kept[other(k)]] if other(k) in kept else []) for k in rows}
    why = diode_untried(out, tg, reach)
    c = collections.Counter({'refuted (a generated input takes the direction)': len(refuted)})
    for k in rows:
        r = acc['rows'][k]
        if r['status'] == 'covered': continue
        if k not in mapped: r['diode'] = 'not tried: no DFSan branch maps to this row'; c['not tried, no DFSan id'] += 1
        elif tried[k]: r['diode'] = f'tried, not reached ({tried[k]} attempt(s), none produced an input that takes it)'; c['tried, not reached'] += 1
        else: r['diode'], key = why(k); c[key] += 1
    acc['diode_runs'].append({'out': out, 'mode': mode, 'rc': rc, 'timed_out': to, 'wall_secs': round(time.time() - t0, 1),
                              'trace_secs': round(t1 - t0), 'plan_secs': round(ta - t1), 'solve_secs': round(t2 - ta), 'seeds': n,
                              'generated': len(gen), 'directions': len(rows), 'results': dict(c), 'refuted': refuted, 'date': time.strftime('%Y-%m-%d %H:%M')})
    jdump(acc, ACCOUNT); log(f"diode: rc {rc}{' TIMED OUT' if to else ''} ({mode}), tracing {t1 - t0:.0f} s, reading traces {ta - t1:.0f} s, solving {t2 - ta:.0f} s, {len(gen)} generated input(s); {dict(c)}")
    for k in refuted: log(f"diode: {'REFUTED' if acc['rows'][k].get('claimed') else 'COVERED'} {k} (claimed {acc['rows'][k].get('claimed')}) seed {acc['rows'][k]['seed']}")


def diode_import():
    """The DIODE stage from a run already made: the latest DIODE-only run on the AFL++ corpus (afl_then_diode.py diode,
    <arm>/afl_then_diode/diode_*/result.json) is booked into a fresh account exactly as `diode` in mode `first` books its
    own run. Its generated inputs are replayed again here; nothing is solved."""
    acc = account()
    if acc['sessions'] or acc.get('carried_from') or acc['diode_runs']: sys.exit(f'diode-import: {ACCOUNT} is not fresh (it has sessions or DIODE runs)')
    res = sorted(glob.glob(f'{ARMS}/afl_then_diode/diode_*/result.json')) or sys.exit(f'diode-import: no {ARMS}/afl_then_diode/diode_*/result.json')
    j = jload(res[-1]); out = os.path.dirname(res[-1]); rows = list(acc['rows']); tg = diode_targets(rows); mapped = set(tg.values())
    why = diode_untried(out, tg, (jload(INDEX) or {}).get('reach'))
    gen = sorted(os.path.join(out, 'gen', f) for f in os.listdir(f'{out}/gen') if not f.endswith('.calcs') and os.path.isfile(os.path.join(out, 'gen', f)))
    if A.dry_run: print(f"DRY diode-import: {out}, {len(gen)} generated input(s), {len(j['covered'])} covered in its result, {len(rows)} row(s)"); return
    got = judge_seeds(acc, gen, 'diode'); tried = j.get('tried', {}); c = collections.Counter({'refuted (a generated input takes the direction)': len(got)})
    for k in rows:
        r = acc['rows'][k]
        if r['status'] == 'covered': r['diode'] = 'solved: a generated input takes the direction'
        elif k not in mapped: r['diode'] = 'not tried: no DFSan branch maps to this row'; c['not tried, no DFSan id'] += 1
        elif tried.get(k): r['diode'] = f'tried, not reached ({tried[k]} attempt(s), none produced an input that takes it)'; c['tried, not reached'] += 1
        else: r['diode'], key = why(k); c[key] += 1
    acc['diode_runs'].append({'out': out, 'mode': 'first', 'imported': True, 'rc': j['rc'], 'timed_out': j['timed_out'], 'trace_secs': j['trace_secs'], 'plan_secs': j['plan_secs'],
                              'solve_secs': j['solve_secs'], 'seeds': j['seeds'], 'generated': len(gen), 'directions': len(rows), 'results': dict(c), 'refuted': got, 'date': j['date']})
    jdump(acc, ACCOUNT); log(f"diode-import: {out}: {len(gen)} generated input(s), {len(got)} of {len(rows)} missed direction(s) covered (the run's own replay: {len(j['covered'])}); {dict(c)}")


# ---------------------------------------------------------------- report
def report():
    acc = account(); R = acc['rows']; c = collections.Counter(r['status'] + (':' + r['class'] if r['status'] == 'impossible' else '') for r in R.values())
    cov = acc['covered_phase3'] + c['covered']; cost = 0; x, v, chain = acc, V, []
    while x:   # a gap round carries the account of an earlier run: the cost is that of the whole chain, harness edits included
        cost += sum(s.get('cost_usd') or 0 for s in x['sessions']) + ((jload(f'{AP}/{v}/{FULL}/input_first/amend.json') or {}).get('cost_usd') or 0)
        v = x.get('carried_from'); x = jload(f'{AP}/{v}/{FULL}/input_first/phase4.json') if v else None
        if x: chain.append((v, x['covered_phase3'] + sum(r['status'] == 'covered' for r in x['rows'].values())))
    how = (f"{acc['covered_phase3']} after the replay on the new harness, +{c['covered']} in the LLM pass; " + ', '.join(f'{n} in {w}' for w, n in chain)) if chain \
        else f"{acc['covered_phase3']} after AFL++, +{c['covered']} in phase 4"
    print(f"{V} {short}: {cov}/{acc['total']} covered ({how}); "
          f"{sum(r['status'] == 'impossible' for r in R.values())} impossible, {c['crash']} crash, {c['special']} special, {c['api_gap']} api_gap, {c['unresolved']} unresolved; "
          f"model ${cost:.2f}" + (f' over {len(chain) + 1} rounds' if chain else ''))
    for k, n in sorted(c.items()): print(f'  {k:28s} {n}')
    dc = collections.Counter((r['diode'] or 'no DIODE run').split(':')[0].split(' (')[0] for r in R.values() if r['status'] != 'covered' or r.get('by') == 'diode')
    for k, n in sorted(dc.items()): print(f'  DIODE {k:40s} {n}')
    odd = [(k, r) for k, r in sorted(R.items(), key=lambda x: C.kparse(x[0])) if r['status'] in ('unresolved', 'api_gap', 'special', 'crash')]
    if odd:
        print('\n  Special cases and open rows:')
        for k, r in odd:
            f, line, col, o, d, fn = k.split('|'); print(f"  - {f}:{line}:{col} {d} {fn} ({r['status']}{' ' + r['gap'] if r.get('gap') else ''}): {r['why'] or 'no explanation given'}")
        print()
    open(f'{IF}/phase4_notes.md', 'w').write(f'# {short} ({V}): special cases and open rows\n\n' + ''.join(
        f"- `{k}` ({r['status']}): {r['why'] or 'no explanation given'}\n" for k, r in odd) + ('' if odd else 'None.\n'))
    for k, r in sorted(R.items(), key=lambda x: C.kparse(x[0])):
        if r['status'] in ('covered', 'unresolved', 'api_gap', 'special', 'crash'): continue
        f, line, col, o, d, fn = k.split('|')
        print(f"  {f}:{line}:{col} {d} {fn}: {r['status']}{' ' + r['class'] + ' @' + r['line'] if r['class'] else ''}"
              + (f" | DIODE {r['diode'][:100]}" if r['diode'] else '') + (f" | {r['why'][:140]}" if r['why'] else ''))


if __name__ == '__main__':
    os.makedirs(P4, exist_ok=True)
    for s in A.stages: {'llm': llm, 'diode': diode, 'diode-import': diode_import, 'report': report}[s]()
