#!/usr/bin/env python3
"""verdict_check.py <app> [--steps 1,2,3] [--budget N] [--dry-run]
Mechanical check of every ledger row with status 'impossible' and checked_by 'none'. Steps run in this order and a
row leaves the queue at the first step that decides it; the deciding step is recorded on the row.

  1 coverage   Is the direction taken under any merged profile on disk, any variant, final corpora and stage pools
               (exact review key, function name as guard)? A covering seed is located through the per-seed profraw
               files, carried to the account harness (same variant: as is; another variant: its extension block
               replaced by the account's, zero-filled; non-lineage variants also as is) and replayed in the account
               variant's coverage binary. Replay covers it -> ledger.overturn(by='coverage'), seed in loop_import/.
               Covered only through another harness: evidence['covered_elsewhere']; a dead / infeasible row then
               becomes open / harness_gap with needs_entry_check (the cluster agent decides internal_only);
               fault_only / internal_only rows keep their class (coverage by another harness is consistent).
  2 DIODE      (a) existing outcome files through diode_join (id join, free). A 'solved' whose produced input is on
               disk and, replayed in the account coverage binary, takes the direction -> overturn(by='diode'); a
               solved that cannot be replayed is evidence only. 'corroborated' (every unsat seed names the same
               blocking check) -> checked_by='diode_shadow' for dead / infeasible; evidence only for fault_only /
               internal_only. (b) for frontier rows still undecided: ONE targeted driver run for the app on the
               account variant (run_param.py's environment and arguments, --site-identity id, small
               --max-attempts, --save-outcomes), seeds = the account's final corpus (every seed that reaches the
               sites), output under <arm>/vcheck/<timestamp>/ only, refused while another driver runs on the
               instance. Generated inputs are replayed and judged by branch coverage; the new outcomes are read
               back through diode_join and the same rules apply.
  3 refuter    (optional, paid) one fresh model subagent per cluster (rows sharing function and cited reason, or
               file and line). It sees the cited reason and the code only and must write a seed that disproves the
               claim, or say it could not. Its only tool is tools/run_seeds.py; the script replays every seed it
               left and judges by branch coverage. Covered -> overturn(by='refuter'); no seed -> checked_by='refuter'.
               Stops BEFORE the next cluster when the budget is spent; untouched rows stay untouched.

Convergence: every row a step touches ends decided, or carries an attempt (stage vcheck_coverage / vcheck_diode_join
/ vcheck_diode / refuter) whose inputs digest makes the next call skip the step unless its inputs changed. No row
leaves a closed state without a covering seed replayed in the account binary or a profile that covers it.

    check(L, steps=(1, 2), budget_usd=0.0, diode_timeout=900, log=print) -> summary dict   (mutates L; caller saves)
"""
import argparse, collections, concurrent.futures, datetime, fcntl, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, 'tools'))
import common as C, ledger          # noqa: E402
import run_seeds as RS              # noqa: E402
sys.path.insert(0, C.DP)
try: import diode_join as DJ
except Exception as _e:             # the join is another module's; step 2 says so and does nothing without it
    DJ = None; DJ_ERR = repr(_e)
from util.paths import LLVM_BIN as LLVM, run_cwd  # noqa: E402
from util import launch  # noqa: E402
from util import run_settings  # noqa: E402
import llm_limit  # noqa: E402
MAN = run_settings.MANIFEST
CLAUDE = llm_limit.CLAUDE
APP_DRIVER_ARGS = run_settings.driver_args(run_settings.load())
CORROBORABLE = ('dead', 'infeasible')       # DIODE cannot corroborate claims about the allocator / the API boundary


def ts(): return datetime.datetime.now().strftime('%Y-%m-%d_%H%M%S')
def vdir(L): return f"{C.arm_dir(L['variant'], L['app'])}/vcheck"
def import_dir(L): return f"{C.arm_dir(L['variant'], L['app'])}/loop_import"


def skip(row, stage, inputs):
    """The step already ran on these inputs (an 'error' result is retried once)."""
    if not ledger.tried(row, stage, inputs): return False
    same = [a for a in row['attempts'] if a['stage'] == stage and a.get('inputs') == inputs]
    return same[-1]['result'] != 'error' or len(same) >= 2


class Ctx:
    """Per-call state: the ledger, pending rows, per-row outcome for the summary, replay memo."""
    def __init__(self, L, log, dry):
        self.L = L; self.log = log; self.dry = dry; self.app = L['app']; self.variant = L['variant']; self.full = C.full(L['app'])
        self.hh = L['harness']; self.outcome = {}; self.step = {}; self.memo = {}; self.t0 = time.time()
        self.tmp = tempfile.mkdtemp(prefix='vcheck_')
        self.acct_ext = C.ext_block(self.variant, self.app)

    def pending(self):
        return [ks for ks, r in self.L['rows'].items() if r['status'] == 'impossible' and r['checked_by'] == 'none']

    def decide(self, ks, outcome, step):
        self.outcome[ks] = outcome; self.step[ks] = step

    # ---- carrying a seed to the account harness and replaying it ----
    def candidates(self, src, from_variant):
        """[(tag, bytes)] forms of *src* (a seed of *from_variant*) that the account harness may accept."""
        raw = open(src, 'rb').read()
        if from_variant == self.variant: return [('as_is', raw)]
        e = C.ext_block(from_variant, self.app)
        out = [('reblocked', b'\0' * self.acct_ext + raw[e:])]
        if from_variant != C.BASE_VARIANT and raw != out[0][1]: out.append(('as_is', raw))
        return out

    def replay(self, blobs):
        """{sha: set of review keys covered in the account coverage binary} for [(name hint, bytes)]; memoised."""
        todo = []
        for hint, b in blobs:
            h = hashlib.sha256(b).hexdigest()
            if h not in self.memo and h not in [x[0] for x in todo]:
                p = os.path.join(self.tmp, h[:20] + os.path.splitext(hint)[1]); open(p, 'wb').write(b); todo.append((h, p))
        if todo:
            for (h, p), r in zip(todo, RS.run([p for _, p in todo], self.variant, self.app)):
                self.memo[h] = r['covered']; os.remove(p)
        return {hashlib.sha256(b).hexdigest(): self.memo[hashlib.sha256(b).hexdigest()] for _, b in blobs}

    def confirm(self, ks, sources, from_variant, by):
        """First of *sources* (seed paths of *from_variant*) that, carried to the account harness, takes direction
        *ks* in the account coverage binary: written to loop_import/ -> (import path, source path, form) or None."""
        k = C.kparse(ks)
        for src in sources:
            cands = self.candidates(src, from_variant)
            cov = self.replay([(os.path.basename(src), b) for _, b in cands])
            for tag, b in cands:
                h = hashlib.sha256(b).hexdigest()
                if k in cov[h]:
                    dst = os.path.join(import_dir(self.L), 'vc_%s_%s%s' % (by, h[:16], os.path.splitext(src)[1]))
                    if not self.dry:
                        os.makedirs(import_dir(self.L), exist_ok=True)
                        if not os.path.exists(dst): open(dst, 'wb').write(b)
                    return dst, src, tag
        return None


# ---------------------------------------------------------------- per-seed coverage of a stage (profraw files)
def _one_profraw(a):
    variant, app, raw = a
    if os.path.getsize(raw) == 0: return None
    with tempfile.TemporaryDirectory(prefix='vc_') as td:
        pd = os.path.join(td, 'p.profdata')
        if subprocess.run([f'{LLVM}/llvm-profdata', 'merge', '-sparse', raw, '-o', pd], capture_output=True).returncode: return None
        try: cov, allk = RS.covered_keys(variant, app, pd)
        except Exception: return None
    bits = 0
    for i, k in enumerate(allk):
        if k in cov: bits |= 1 << i
    return C.digest(allk), bits, allk


def seed_cov(cx, variant, stage):
    """({review key: bit index}, {seed name: bitmap}) for the per-seed profiles of <variant>/<stage>/replay. Cached in
    <account arm>/vcheck/seedcov/ by profraw size and mtime, so a second call replays and exports nothing."""
    rd = f'{C.arm_dir(variant, cx.app)}/{stage}/replay'
    raws = sorted(glob.glob(rd + '/*.profraw'))
    cp = f"{vdir(cx.L)}/seedcov/{variant}__{stage.replace('/', '__')}.json"
    try: cache = json.load(open(cp))
    except Exception: cache = {'keys': None, 'seeds': {}}
    stamp = [os.path.getmtime(C.binary(variant, cx.app)), os.path.getsize(C.binary(variant, cx.app))]
    if cache.get('binary') != stamp: cache = {'keys': None, 'seeds': {}, 'binary': stamp}
    todo = []
    for raw in raws:
        st = os.stat(raw); e = cache['seeds'].get(os.path.basename(raw)[:-len('.profraw')])
        if not e or e[0] != st.st_size or e[1] != st.st_mtime_ns: todo.append(raw)
    if todo:
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            for raw, r in zip(todo, ex.map(_one_profraw, [(variant, cx.app, x) for x in todo])):
                st = os.stat(raw); name = os.path.basename(raw)[:-len('.profraw')]
                if r is None: cache['seeds'][name] = [st.st_size, st.st_mtime_ns, '0']; continue
                if cache['keys'] is None: cache['keys'] = [list(k) for k in r[2]]; cache['kd'] = r[0]
                cache['seeds'][name] = [st.st_size, st.st_mtime_ns, '%x' % r[1] if r[0] == cache['kd'] else '0']
        if not cx.dry or not os.path.exists(cp):
            os.makedirs(os.path.dirname(cp), exist_ok=True); tmp = cp + '.tmp'; json.dump(cache, open(tmp, 'w')); os.replace(tmp, cp)
    idx = {tuple(k): i for i, k in enumerate(cache['keys'] or [])}
    return idx, {n: int(e[2], 16) for n, e in cache['seeds'].items()}


def seed_path(cx, variant, stage, name):
    a = f'{C.arm_dir(variant, cx.app)}/{stage}'
    for sub in ('corpus', 'gen', '.'):
        p = os.path.join(a, sub, name)
        if os.path.isfile(p): return p
    return None


def covering_seeds(cx, variant, stage, k, limit=3):
    """Up to *limit* seed files of the stage that take direction *k* under that variant's binary, smallest first."""
    idx, bm = seed_cov(cx, variant, stage)
    if k not in idx: return []
    bit = 1 << idx[k]
    ps = [p for p in (seed_path(cx, variant, stage, n) for n, b in bm.items() if b & bit) if p]
    return sorted(ps, key=lambda p: (os.path.getsize(p), p))[:limit]


# ---------------------------------------------------------------- step 1: coverage
def coverage_table(cx):
    """({review key: [(variant, stage)]} over every merged profile on disk, inputs digest of the profiles read)."""
    hits = collections.defaultdict(list); seen = []
    for v in C.variants(cx.app):
        if not os.path.exists(C.binary(v, cx.app)): continue
        for stage, pd in C.profiles(v, cx.app).items():
            try: d = C.directions(v, cx.app, pd)
            except Exception as e: cx.log(f'  coverage: {v}/{stage} unreadable ({str(e)[:60]})'); continue
            seen.append((v, stage, os.path.getsize(pd), int(os.path.getmtime(pd))))
            for k, c in d.items():
                if c: hits[k].append((v, stage))
    return hits, C.digest(cx.hh, 'coverage', sorted(seen)), len(seen)


def step_coverage(cx):
    rows = cx.pending()
    if not rows: return
    hits, inputs, nprof = coverage_table(cx)
    cx.log(f'step 1 coverage: {len(rows)} rows against {nprof} merged profiles')
    rank = lambda vs: (0 if vs[0] == cx.variant else 1 if vs[0] == C.BASE_VARIANT else 2, vs[1] != 'final_seq', vs)
    for ks in rows:
        r = cx.L['rows'][ks]; k = C.kparse(ks)
        if skip(r, 'vcheck_coverage', inputs): continue
        hs = sorted(hits.get(k, []), key=rank)
        if not hs:
            ledger.attempt(r, 'vcheck_coverage', inputs, 'not covered by any profile'); continue
        found = None; tried = 0
        for v, stage in hs[:8]:                                   # account first, then the base variant, then others
            srcs = covering_seeds(cx, v, stage, k); tried += len(srcs)
            found = cx.confirm(ks, srcs, v, 'coverage')
            if found: break
        lineage = [h for h in hs if h[0] in (cx.variant, C.BASE_VARIANT)]
        if found:
            dst, src, form = found
            r['evidence']['covering'] = {'variant': v, 'stage': stage, 'seed': src, 'import': dst, 'form': form}
            note = f'covered by {v}/{stage} seed {os.path.basename(src)}; {form} replay in {cx.variant} takes it'
            ledger.overturn(cx.L, ks, 'coverage', dst, note)
            ledger.attempt(r, 'vcheck_coverage', inputs, 'overturned', seed=dst)
            cx.decide(ks, 'overturned_coverage', 1); cx.log(f'  OVERTURNED {ks} [{r["prev"]["subreason"]}]: {note}'); continue
        other = [h for h in hs if h not in lineage] or hs
        r['evidence']['covered_elsewhere'] = {'variant': other[0][0], 'stage': other[0][1],
                                              'all': sorted({f'{a}/{b}' for a, b in hs})[:40], 'seeds_replayed': tried}
        if lineage: r['evidence']['lineage_replay_failed'] = [f'{a}/{b}' for a, b in lineage][:10]
        if r['subreason'] in CORROBORABLE:
            # a profile takes a direction called dead / infeasible: the claim is contradicted, but no seed reproduces
            # it on the account harness. Reachable through some harness -> harness_gap; whether that harness enters
            # through the public API (else internal_only, still closed) is the cluster agent's call.
            r['prev'] = {'status': r['status'], 'subreason': r['subreason']}
            r['status'] = 'open'; r['subreason'] = 'harness_gap'; r['checked_by'] = 'coverage'
            r['evidence']['needs_entry_check'] = True
            ledger.attempt(r, 'vcheck_coverage', inputs, 'reopened harness_gap')
            cx.decide(ks, 'reopened_harness_gap', 1)
            cx.log(f"  REOPENED {ks} [{r['prev']['subreason']} -> harness_gap]: covered in {other[0][0]}/{other[0][1]}, not reproduced on {cx.variant}")
        else:
            ledger.attempt(r, 'vcheck_coverage', inputs, 'covered elsewhere, consistent with ' + r['subreason'])


# ---------------------------------------------------------------- step 2: DIODE
def outcome_inputs(cx):
    fs = []
    for v in DJ.outcome_variants(cx.full):
        for p in DJ.outcome_files(v, cx.full): fs.append((p, os.path.getsize(p), int(os.path.getmtime(p))))
    return C.digest(cx.hh, 'diode_join', sorted(fs))


def solved_sources(cx, k, rec):
    """Seed files that may be the input a 'solved' record produced: the generated seeds of that arm which take *k*
    under their own variant's binary (arm replay profiles), else every generated seed of the arm (capped)."""
    out = []
    for arm in sorted({(s['variant'], s['arm']) for s in rec['solved']}, key=lambda x: (x[0] != cx.variant, x)):
        v, a = arm; ad = f'{C.arm_dir(v, cx.app)}/{a}'
        if glob.glob(ad + '/replay/*.profraw'): srcs = covering_seeds(cx, v, a, k, limit=3)
        else:
            g = [os.path.join(ad, 'gen', f) for f in sorted(os.listdir(ad + '/gen'))] if os.path.isdir(ad + '/gen') else []
            srcs = sorted((p for p in g if os.path.isfile(p) and not p.endswith('.calcs')), key=lambda p: (os.path.getsize(p), p))[:400]
        if srcs: out.append((v, a, srcs))
    return out


def diode_decide(cx, ks, recs_all, recs_acct, stage, inputs):
    """Apply the solved / corroborated rules to one row from id-joined outcomes. True when the row was decided."""
    r = cx.L['rows'][ks]; k = C.kparse(ks); rec = recs_all.get(k); ev = DJ.evidence(rec); eva = DJ.evidence(recs_acct.get(k))
    if ev['status'] in ('solved', 'mixed'):
        tried = []
        for v, a, srcs in solved_sources(cx, k, rec):
            found = cx.confirm(ks, srcs, v, 'diode'); tried.append(f'{v}/{a}:{len(srcs)}')
            if found:
                dst, src, form = found
                r['evidence']['covering'] = {'variant': v, 'stage': a, 'seed': src, 'import': dst, 'form': form}
                note = f'DIODE solved it in {v}/{a} ({os.path.basename(src)}); {form} replay in {cx.variant} takes it'
                ledger.overturn(cx.L, ks, 'diode', dst, note); ledger.attempt(r, stage, inputs, 'overturned', seed=dst)
                cx.decide(ks, 'overturned_diode', 2); cx.log(f'  OVERTURNED {ks} [{r["prev"]["subreason"]}]: {note}'); return True
        r['evidence']['diode_solved_unreplayed'] = {'detail': ev['detail'], 'arms_tried': tried,
                                                    'why': 'no generated seed of the solving arm takes the direction in the account coverage binary' if tried
                                                           else 'the solving arm keeps no generated seeds / per-seed profiles'}
        ledger.attempt(r, stage, inputs, 'solved, not replayed'); return False
    best = eva if eva['status'] == 'corroborated' else ev if ev['status'] == 'corroborated' else None
    if best:
        src_rec = recs_acct.get(k) if best is eva else rec
        info = {'blocking': best['blocking'], 'n_unsat_seeds': best['n_unsat_seeds'], 'detail': best['detail'],
                'n_shadow_seeds': len({s for u in src_rec['unsat'] for s in u['shadow']}),
                'scope': 'account variant' if best is eva else 'all variants',
                'variants': sorted({u['variant'] for u in (recs_acct.get(k) if best is eva else rec)['unsat']})}
        if r['subreason'] in CORROBORABLE:
            r['evidence']['diode'] = info; r['checked_by'] = 'diode_shadow'; ledger.attempt(r, stage, inputs, 'corroborated')
            cx.decide(ks, 'corroborated', 2); cx.log(f"  corroborated {ks} [{r['subreason']}]: blocked by {info['blocking']} ({info['n_shadow_seeds']} of {info['n_unsat_seeds']} unsat seeds name it, {info['scope']})")
            return True
        r['evidence']['diode'] = dict(info, note=f"consistent with the verdict; DIODE cannot corroborate {r['subreason']}")
        ledger.attempt(r, stage, inputs, 'shadowed, class not corroborable'); return False
    if ev['status'] != 'none':
        r['evidence']['diode_unsat'] = {'status': ev['status'], 'n_unsat_seeds': ev['n_unsat_seeds'], 'detail': ev['detail'][:300],
                                        'account': {'status': eva['status'], 'n_unsat_seeds': eva['n_unsat_seeds'], 'detail': eva['detail'][:300]}}
    ledger.attempt(r, stage, inputs, ev['status'] if ev['status'] != 'none' else 'no outcome')
    return False


def other_driver(cx):
    """pid of a coverage driver (or a run_param chain) working on this app instance, else None."""
    info = json.load(open(MAN))['apps'][cx.full]['info'].encode(); ah = f'{C.PARAM}/{cx.variant}/apps'.encode()
    for pid in os.listdir('/proc'):
        if not pid.isdigit() or int(pid) == os.getpid(): continue
        try: cmd = open(f'/proc/{pid}/cmdline', 'rb').read()
        except Exception: continue
        if b'run_coverage_driver_on.py' in cmd and info in cmd:
            try: env = open(f'/proc/{pid}/environ', 'rb').read()
            except Exception: return int(pid)                    # cannot tell which instance: assume this one
            if b'APP_HOME=' + ah + b'\0' in env + b'\0': return int(pid)
        elif b'run_param.py' in cmd and cx.full.encode() in cmd and (b'\0' + cx.variant.encode() + b'\0') in cmd: return int(pid)
    return None


def driver_env(cx):
    st = C.status(cx.variant, cx.app); man = run_settings.load()
    tc = (st.get('build') or {}).get('toolchain') or run_settings.toolchain(man, cx.variant, cx.full)
    env = {k: v for k, v in os.environ.items() if k != 'DONT_REMOVE_FILES'}
    env.update({'COMFORT_RUNNER': 'dfsan', 'DFSAN_COVERAGE': '1', 'OPT': '-O0', 'APP_HOME': f'{C.PARAM}/{cx.variant}/apps',
                'PATH': tc['path'] + ':' + env['PATH'], 'DFSAN_PARSE_EXTRA_ARGS': tc.get('parse_args', '-fp'),
                'COMFORT_STRING_SAFE_BYTES': '1', 'COMFORT_SOFT_LOOP_EXIT': '1', 'COMFORT_MODEL_STRLEN': '1',
                'COMFORT_MODEL_STRSTR': '1', 'DFSAN_PARSE_MEM_MB': '6144'})
    if tc.get('cflags'): env['DFSAN_EXTRA_CFLAGS'] = tc['cflags']
    if man['apps'].get(cx.full, {}).get('fast_trace'): env.setdefault('DFSAN_PARSE_TIMEOUT_S', '90')
    return env, tc


def targeted_run(cx, rows, timeout, max_attempts):
    """One driver run for the app on the account variant. -> dict(out dir, rc, timed_out, wall, gen seeds) or
    {'refused': why}. Seeds: the account's final corpus (+ loop_import), hard-linked into the run's own pool so the
    .calcs traces are written there; traces are kept in vcheck/calcs/ for the next run."""
    pid = other_driver(cx)
    if pid: return {'refused': f'another driver / chain (pid {pid}) is running on {cx.variant}/{cx.full}'}
    man = json.load(open(MAN)); cfg = man['apps'][cx.full]; d = {**man['defaults']['diode'], **cfg.get('diode', {})}
    arm = C.arm_dir(cx.variant, cx.app); binary = C.binary(cx.variant, cx.app)
    build = f'{C.PARAM}/{cx.variant}/apps/{cx.full}/default/build/{cx.full}'; src = cfg['cert_sources'][0]
    cov_src = sorted(glob.glob(os.path.join(build, src)))[0] if '*' in src else os.path.join(build, src)
    os.makedirs(vdir(cx.L), exist_ok=True)
    lock = open(f'{vdir(cx.L)}/driver.lock', 'w')
    try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: return {'refused': 'another verdict_check driver run holds vcheck/driver.lock'}
    out = f'{vdir(cx.L)}/{ts()}'; pool = f'{out}/seedpool'; calcs = f'{vdir(cx.L)}/calcs'
    os.makedirs(pool); os.makedirs(f'{out}/gen'); os.makedirs(calcs, exist_ok=True)
    n = 0
    for sd in (f'{arm}/final_seq/corpus', import_dir(cx.L)):
        for f in sorted(os.listdir(sd)) if os.path.isdir(sd) else []:
            p = os.path.join(sd, f)
            if f.endswith('.calcs') or not os.path.isfile(p) or os.path.exists(os.path.join(pool, f)): continue
            try: os.link(p, os.path.join(pool, f))
            except OSError: shutil.copy(p, os.path.join(pool, f))
            c = os.path.join(calcs, f'{f}.{C.sha(p)[:12]}.calcs')
            if os.path.exists(c): os.link(c, os.path.join(pool, f + '.calcs'))
            n += 1
    files = sorted({C.kparse(ks)[0] for ks in rows})
    env, tc = driver_env(cx)
    cmd = [C.PY, f'{C.ROOT}/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'], '--instance', 'default',
           '--max-prefix', str(d['max_prefix']), '--max-attempts', str(max_attempts), '--solver-timeout', str(d['solver_timeout']),
           '--max-rounds', '2', '--cov-binary', binary, '--cov-profdata', f'{arm}/final_seq/replay/merged.profdata',
           '--cov-source', cov_src, '--llvm-cov', f'{LLVM}/llvm-cov', '--site-identity', 'id', '-s', pool, '-o', f'{out}/gen',
           # the driver matches this regex against the site's source PATH only (schedule.py), so the filter is the
           # files of the rows; within them it attempts only directions no pool seed takes, i.e. the missed ones
           '--include-site-regex', '(%s)$' % '|'.join(re.escape(f) for f in files),
           '--save-outcomes', f'{out}/solver_outcomes.json', '--report-json', f'{out}/driver_report.json']
    cmd += (['--retarget-carried'] if tc.get('retarget') else []) + (['--round-attempts', str(tc['round_attempts'])] if tc.get('round_attempts') else [])
    cmd += (['--attempt-timeout', str(tc['attempt_timeout'])] if tc.get('attempt_timeout') else []) + APP_DRIVER_ARGS.get(cx.full, [])
    json.dump({'rows': rows, 'cmd': cmd, 'seeds': n, 'timeout': timeout}, open(f'{out}/vcheck_run.json', 'w'), indent=1)
    cx.log(f'step 2 targeted driver: {len(rows)} rows, {n} seeds, files {files}, max {max_attempts} attempts, cap {timeout} s -> {out}')
    t0 = time.time()
    with open(f'{out}/driver.log', 'w') as lg:
        lg.write('+ ' + ' '.join(cmd) + '\n'); lg.flush()
        d = launch.run(cmd, stdout=lg, stderr=subprocess.STDOUT, env=env, cwd=run_cwd(), timeout=timeout)
        rc, to = d.rc, d.timed_out
    # keep the traces for the next run when they are small (VCHECK_CALCS_CACHE_MB, default 2048; some apps' traces
    # run to tens of GB), then drop the run's pool: its seeds are links and the outcome file only names them
    tr = [f for f in os.listdir(pool) if f.endswith('.calcs')]
    if sum(os.path.getsize(os.path.join(pool, f)) for f in tr) <= float(os.environ.get('VCHECK_CALCS_CACHE_MB', '2048')) * (1 << 20):
        for f in tr:
            c = os.path.join(calcs, f'{f[:-6]}.{C.sha(os.path.join(pool, f[:-6]))[:12]}.calcs')
            if not os.path.exists(c):
                try: os.link(os.path.join(pool, f), c)
                except OSError: pass
    shutil.rmtree(pool, ignore_errors=True)
    gen = sorted(os.path.join(out, 'gen', f) for f in os.listdir(f'{out}/gen') if not f.endswith('.calcs') and os.path.isfile(os.path.join(out, 'gen', f)))
    fcntl.flock(lock, fcntl.LOCK_UN); lock.close()
    return {'out': out, 'rc': rc, 'timed_out': to, 'wall': round(time.time() - t0, 1), 'gen': gen, 'seeds': n,
            'outcomes': os.path.exists(f'{out}/solver_outcomes.json')}


def corpus_digest(cx, max_attempts):
    names = []
    for sd in (f'{C.arm_dir(cx.variant, cx.app)}/final_seq/corpus', import_dir(cx.L)):
        names += sorted(f for f in os.listdir(sd) if not f.endswith('.calcs')) if os.path.isdir(sd) else []
    return C.digest(cx.hh, 'diode', C.digest(names), max_attempts)


def step_diode(cx, timeout, max_attempts, summary):
    if DJ is None:
        cx.log(f'step 2 DIODE: diode_join could not be imported ({DJ_ERR}); nothing done'); summary['diode'] = 'diode_join import failed'; return
    rows = cx.pending()
    if not rows: return
    # (a) outcomes already on disk
    inputs = outcome_inputs(cx)
    todo = [ks for ks in rows if not skip(cx.L['rows'][ks], 'vcheck_diode_join', inputs)]
    if todo:
        recs_all = DJ.load_outcomes(cx.full); recs_acct = DJ.load_outcomes(cx.full, [cx.variant]) if cx.variant in DJ.outcome_variants(cx.full) else {}
        cx.log(f'step 2 DIODE (existing outcomes, id join): {len(todo)} rows, outcome variants {DJ.outcome_variants(cx.full)}')
        for ks in todo: diode_decide(cx, ks, recs_all, recs_acct, 'vcheck_diode_join', inputs)
    # (b) one targeted run for the frontier rows that are still undecided
    inputs = corpus_digest(cx, max_attempts)
    rows = [ks for ks in cx.pending() if cx.L['rows'][ks].get('state') == 'frontier' and not skip(cx.L['rows'][ks], 'vcheck_diode', inputs)]
    if not rows: return
    if cx.dry:
        cx.log(f'step 2 targeted driver: dry run, would attempt {len(rows)} frontier rows'); summary['diode_run'] = f'dry run ({len(rows)} rows)'; return
    run = targeted_run(cx, rows, timeout, max_attempts)
    if run.get('refused'):
        cx.log('step 2 targeted driver REFUSED: ' + run['refused']); summary['diode_run'] = 'refused: ' + run['refused']; return
    summary['diode_run'] = {k: (len(v) if k == 'gen' else v) for k, v in run.items()}
    cx.log(f"  driver rc {run['rc']}{' TIMED OUT' if run['timed_out'] else ''}, {run['wall']} s, {len(run['gen'])} generated inputs, outcomes saved: {run['outcomes']}")
    # every generated input is judged by branch coverage in the account coverage binary, whatever the outcome file says
    if run['gen']:
        cov = cx.replay([(os.path.basename(p), open(p, 'rb').read()) for p in run['gen']])
        taken = set().union(*cov.values()) if cov else set()
        # rows closed on shadow evidence are checked too: an input that takes the direction outranks an unsat
        shadowed = [ks for ks, r in cx.L['rows'].items() if r['status'] == 'impossible' and r['checked_by'] == 'diode_shadow']
        for ks in rows + shadowed:
            if C.kparse(ks) not in taken: continue
            r = cx.L['rows'][ks]; found = cx.confirm(ks, sorted(run['gen'], key=os.path.getsize), cx.variant, 'diode')
            if not found: continue
            dst, src, form = found; arm = os.path.relpath(run['out'], C.arm_dir(cx.variant, cx.app))
            r['evidence']['covering'] = {'variant': cx.variant, 'stage': arm, 'seed': src, 'import': dst, 'form': form}
            note = f'targeted DIODE run {arm} produced {os.path.basename(src)}; replay in {cx.variant} takes it'
            ledger.overturn(cx.L, ks, 'diode', dst, note); ledger.attempt(r, 'vcheck_diode', inputs, 'overturned', seed=dst, run=run['out'])
            cx.decide(ks, 'overturned_diode', 2); cx.log(f'  OVERTURNED {ks} [{r["prev"]["subreason"]}]: {note}')
        # free by-product: a generated input that takes a direction the ledger holds open goes to loop_import too
        # (the row stays open until the measure stage sees it covered)
        nopen = 0
        for ks, r in cx.L['rows'].items():
            if r['status'] in ('open', 'no_verdict') and C.kparse(ks) in taken and 'covering' not in r['evidence']:
                found = cx.confirm(ks, sorted(run['gen'], key=os.path.getsize), cx.variant, 'diode')
                if found:
                    r['evidence']['covering'] = {'variant': cx.variant, 'stage': os.path.relpath(run['out'], C.arm_dir(cx.variant, cx.app)),
                                                 'seed': found[1], 'import': found[0], 'form': found[2]}
                    ledger.attempt(r, 'vcheck_diode', inputs, 'open row covered by a generated input', seed=found[0]); nopen += 1
        if nopen: summary['diode_run']['open_rows_covered'] = nopen; cx.log(f'  {nopen} open ledger rows are taken by generated inputs (seeds in loop_import)')
    rows = [ks for ks in rows if cx.L['rows'][ks]['status'] == 'impossible']
    if not run['outcomes']:
        for ks in rows: ledger.attempt(cx.L['rows'][ks], 'vcheck_diode', inputs, 'driver timed out, no outcomes' if run['timed_out'] else 'error', run=run['out'])
        return
    for fn in ('_scan',):                                         # diode_join memoises the scan; the new file must be read
        f = getattr(DJ, fn, None)
        if f is not None and hasattr(f, 'cache_clear'): f.cache_clear()
    recs_all = DJ.load_outcomes(cx.full); recs_acct = DJ.load_outcomes(cx.full, [cx.variant])
    st = collections.Counter()
    for ks in rows:
        diode_decide(cx, ks, recs_all, recs_acct, 'vcheck_diode', inputs)
        cx.L['rows'][ks]['attempts'][-1]['run'] = run['out']; st[cx.L['rows'][ks]['attempts'][-1]['result']] += 1
    summary['diode_run']['results'] = dict(st)
    cx.log(f'  targeted run, per row: {dict(st)}')


# ---------------------------------------------------------------- step 3: refuter
CLASS_CLAIM = {
    'dead': 'the direction can never be taken, by any input, through any caller',
    'infeasible': 'no input can make the condition go this way given the checks that precede it',
    'fault_only': 'the direction is taken only when an allocation or a system call fails, which no input can cause',
    'internal_only': 'the direction is reachable only by setting internal state by hand (calling an internal function '
                     'directly or hand-building a structure); no input passed through the public API reaches it'}

PROMPT = """You are a refuter. A reviewer closed %(n)d branch direction(s) of the library in src/ as impossible to cover.
Your job is to DISPROVE that: produce an input file for the harness that takes at least one of them. Read CLAIM.md
(the directions and the reviewer's stated reason, which is all you are given and may be wrong), src/ (the library) and
harness.c (the fuzz harness: it reads ONE input file named on its command line; read it to learn the input layout,
including any leading parameter / extension-block bytes). examples/ holds a few existing inputs for the layout only.

Rules
- A seed is a file under out/. Check seeds with the one tool you have, which takes a LIST of files:
      python3 run_seeds.py out/a.bin out/b.bin ...
  It runs each on the coverage build and prints which of the claimed directions it took, and for the others whether
  the branch was executed at all. Shell loops are not available: always pass several files to one call.
- Write binary seeds with python3 (python3 -c '...' or a script you create with the Write tool and run with python3).
- %(entry)s
- You cannot edit or rebuild the harness or the library, and you cannot inject allocation or system-call failures.
- Only branch coverage reported by run_seeds.py counts. A seed that crashes or times out before exit covers nothing.
- Work at the claim: look for the hole in the reviewer's reason (an off-by-one, a flag combination, a second caller,
  a length or state the reason forgot). Do not restate the reason.
- Stop as soon as one seed takes a claimed direction (keep it in out/), or when you are confident you cannot.
  If you could not, write out/NO_SEED.md: two or three sentences on what you tried and what blocks it.
Reply with one line: REFUTED <seed file> or NO_SEED."""


def clusters(cx, rows):
    """Rows sharing function and cited reason, or file and line (union-find) -> list of key lists."""
    par = {ks: ks for ks in rows}
    def find(x):
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    by = collections.defaultdict(list)
    for ks in rows:
        r = cx.L['rows'][ks]
        by[('fr', r['function'], re.sub(r'\s+', ' ', r['evidence'].get('reason', '')).strip())].append(ks)
        by[('fl', r['file'], r['line'])].append(ks)
    for g in by.values():
        for x in g[1:]: par[find(x)] = find(g[0])
    out = collections.defaultdict(list)
    for ks in rows: out[find(ks)].append(ks)
    return sorted((sorted(g, key=C.kparse) for g in out.values()), key=lambda g: C.kparse(g[0]))


def refuter_sandbox(cx, n, keys):
    arm = C.arm_dir(cx.variant, cx.app); sb = f'{vdir(cx.L)}/refuter/{ts()}_c{n}'
    build = f'{C.PARAM}/{cx.variant}/apps/{cx.full}/default/build/{cx.full}'
    os.makedirs(f'{sb}/out'); os.makedirs(f'{sb}/examples')
    if os.path.isdir(f'{arm}/harness/sandbox/src'): shutil.copytree(f'{arm}/harness/sandbox/src', f'{sb}/src')
    else:
        os.makedirs(f'{sb}/src')
        for p in glob.glob(f'{build}/**/*', recursive=True):
            if os.path.isfile(p) and re.search(r'\.(c|h|cc|cpp|hpp|inc)$', p) and os.path.basename(p) != os.path.basename(f'{cx.full}.c'):
                q = os.path.join(sb, 'src', os.path.relpath(p, build)); os.makedirs(os.path.dirname(q), exist_ok=True); shutil.copy(p, q)
    h = next((p for p in (f'{arm}/harness/final/harness.c', f'{build}/{cx.full}.c', f'{build}/{cx.full}.cpp') if os.path.exists(p)), None)
    if h: shutil.copy(h, f'{sb}/harness.c')
    corp = f'{arm}/final_seq/corpus'
    ex = sorted((os.path.join(corp, f) for f in os.listdir(corp)), key=lambda p: (os.path.getsize(p), p)) if os.path.isdir(corp) else []
    ex = [p for p in ex if os.path.getsize(p) > cx.acct_ext + 4]
    for p in ex[:2] + ex[len(ex) // 2:len(ex) // 2 + 2]: shutil.copy(p, f'{sb}/examples/')
    json.dump({'app': cx.app, 'variant': cx.variant, 'keys': keys}, open(f'{sb}/.targets.json', 'w'))
    open(f'{sb}/run_seeds.py', 'w').write(
        '#!/usr/bin/env python3\n"""run_seeds.py <seed file> [<seed file> ...]: run each seed on the coverage build; prints which of the\n'
        'claimed directions it took."""\nimport os, sys\nhere = os.path.dirname(os.path.abspath(__file__))\n'
        'os.environ["RUN_SEEDS_TARGETS"] = os.path.join(here, ".targets.json")\n'
        f'os.execv({C.PY!r}, [{C.PY!r}, {os.path.join(HERE, "tools", "run_seeds.py")!r}] + sys.argv[1:])\n')
    src_lines = {}
    def code(f, line):
        if f not in src_lines:
            ps = glob.glob(f'{sb}/src/**/{f}', recursive=True)
            src_lines[f] = open(ps[0], errors='replace').read().split('\n') if ps else []
        return src_lines[f][line - 1].strip() if 0 < line <= len(src_lines[f]) else ''
    md = ['# Claimed impossible', '', 'dir T = the condition starting at that line:column evaluates true, F = false.', '']
    reasons = collections.OrderedDict()
    for ks in keys:
        r = cx.L['rows'][ks]; reasons.setdefault((r['subreason'], r['evidence'].get('reason', '')), []).append(ks)
    for (sub, why), ks_ in reasons.items():
        md += [f'## class {sub}: {CLASS_CLAIM.get(sub, sub)}', '', "Reviewer's reason: " + (why or '(none given)'), '', 'Directions:']
        for ks in ks_:
            r = cx.L['rows'][ks]
            md.append(f"- {r['file']}:{r['line']}:{r['col']} dir {r['dir']} in {r['function']}   `{code(r['file'], r['line'])}`")
        md.append('')
    open(f'{sb}/CLAIM.md', 'w').write('\n'.join(md))
    return sb


def step_refuter(cx, budget, per_cluster, model, max_clusters, summary):
    import llm_limit
    rows = cx.pending()
    inputs = {ks: C.digest(cx.hh, 'refuter', model, cx.L['rows'][ks]['evidence'].get('reason', ''), cx.L['rows'][ks]['subreason']) for ks in rows}
    rows = [ks for ks in rows if not skip(cx.L['rows'][ks], 'refuter', inputs[ks])]
    cl = clusters(cx, rows); spent = 0.0; done = 0
    cx.log(f'step 3 refuter: {len(rows)} rows in {len(cl)} clusters, budget ${budget:.2f}, up to ${per_cluster:.2f} per cluster, model {model}')
    summary['refuter'] = {'clusters': len(cl), 'run': 0, 'usd': 0.0, 'stopped': ''}
    for n, keys in enumerate(cl, 1):
        left = budget - spent
        if left < min(0.2, per_cluster):
            summary['refuter']['stopped'] = f'budget spent before cluster {n} of {len(cl)}'; cx.log('  ' + summary['refuter']['stopped']); break
        if max_clusters and done >= max_clusters:
            summary['refuter']['stopped'] = f'cluster limit {max_clusters} reached'; cx.log('  ' + summary['refuter']['stopped']); break
        if cx.dry: cx.log(f'  dry run: cluster {n}: {len(keys)} rows, {keys[0]} ...'); continue
        subs = {cx.L['rows'][ks]['subreason'] for ks in keys}
        entry = ('The seed must go through the harness input: the claim is that only hand-set internal state reaches these '
                 'directions, so only an ordinary input file through the harness as built disproves it.' if 'internal_only' in subs
                 else 'The seed must be an ordinary input file for the harness as built.')
        sb = refuter_sandbox(cx, n, keys)
        cmd = [CLAUDE, '-p', PROMPT % {'n': len(keys), 'entry': entry}, '--output-format', 'json', '--model', model,
               '--no-session-persistence', '--max-budget-usd', '%.2f' % min(left, per_cluster),
               '--allowedTools', 'Read', 'Glob', 'Grep', 'Write', 'Edit', 'Bash(python3:*)', 'Bash(ls:*)', 'Bash(cat:*)',
               'Bash(head:*)', 'Bash(wc:*)', 'Bash(grep:*)', 'Bash(xxd:*)', 'Bash(mkdir:*)',
               '--disallowedTools', 'Agent', 'Task', 'WebSearch', 'WebFetch', 'NotebookEdit']
        t0 = time.time(); raw, err, rc, wall, _ = llm_limit.run_cli(cmd, sb, 1500, cx.log)
        open(f'{sb}/result.json', 'w').write(raw or '')
        try: res = json.loads(raw)
        except Exception: res = {}
        cost = float(res.get('total_cost_usd') or 0); spent += cost; done += 1
        llm_limit.add_cost(cost, f'{cx.variant}/{cx.full}/refuter')
        if cost: cx.L['spend'].append({'who': 'refuter', 'usd': round(cost, 4), 'date': ledger.now()})
        summary['refuter']['run'] = done; summary['refuter']['usd'] = round(spent, 4)
        # the script judges: every file left in out/ is replayed, whatever the model said
        seeds = [os.path.join(sb, 'out', f) for f in sorted(os.listdir(f'{sb}/out'))
                 if os.path.isfile(os.path.join(sb, 'out', f)) and not re.search(r'\.(md|py|profraw|profdata)$', f)
                 and 0 < os.path.getsize(os.path.join(sb, 'out', f)) <= 1 << 20]
        note = ''
        if os.path.exists(f'{sb}/out/NO_SEED.md'): note = open(f'{sb}/out/NO_SEED.md', errors='replace').read().strip()[:600]
        note = note or (res.get('result') or '').strip()[:600]
        capped = (res.get('subtype') or '').startswith('error_max_budget')
        failed = not res or (res.get('is_error') and not capped)
        cov = cx.replay([(os.path.basename(p), open(p, 'rb').read()) for p in seeds]) if seeds else {}
        taken = set().union(*cov.values()) if cov else set(); share = cost / len(keys); nover = 0
        for ks in keys:
            r = cx.L['rows'][ks]
            found = cx.confirm(ks, sorted(seeds, key=os.path.getsize), cx.variant, 'refuter') if C.kparse(ks) in taken else None
            if found:
                dst, src, form = found; nover += 1
                r['evidence']['covering'] = {'variant': cx.variant, 'stage': os.path.relpath(sb, C.arm_dir(cx.variant, cx.app)), 'seed': src, 'import': dst, 'form': form}
                r['evidence']['refuter'] = {'result': 'seed', 'sandbox': sb, 'model': model}
                ledger.overturn(cx.L, ks, 'refuter', dst, f'refuter seed {os.path.basename(src)} takes it in {cx.variant}')
                ledger.attempt(r, 'refuter', inputs[ks], 'overturned', cost=share, seed=dst)
                cx.decide(ks, 'overturned_refuter', 3); cx.log(f'  OVERTURNED {ks} [{r["prev"]["subreason"]}] by the refuter: {dst}')
            elif failed:
                ledger.attempt(r, 'refuter', inputs[ks], 'error', cost=share, note=(err or raw or '')[:200])
            else:
                r['checked_by'] = 'refuter'
                r['evidence']['refuter'] = {'result': 'no_seed', 'note': note + (' [stopped at its budget]' if capped else ''),
                                            'seeds_tried': len(seeds), 'sandbox': sb, 'model': model}
                ledger.attempt(r, 'refuter', inputs[ks], 'no_seed', cost=share)
                cx.decide(ks, 'refuter_no_seed', 3)
        cx.log(f"  cluster {n}/{len(cl)}: {len(keys)} rows ({cx.L['rows'][keys[0]]['function']}), ${cost:.2f}, {round(time.time() - t0)} s, "
               f"{len(seeds)} seeds left, {nover} overturned{', MODEL CALL FAILED' if failed else ''}")
    return spent


# ---------------------------------------------------------------- entry points
OUTCOMES = ('overturned_coverage', 'overturned_diode', 'overturned_refuter', 'reopened_harness_gap', 'corroborated',
            'refuter_no_seed', 'unchanged')


def check(L, steps=(1, 2), budget_usd=0.0, diode_timeout=900, log=print, dry=False, max_attempts=200,
          per_cluster_usd=0.75, model='claude-sonnet-5', max_clusters=0):
    """Check every 'impossible' / checked_by 'none' row of ledger *L* (mutated; the caller saves). Returns a summary:
    {'rows', 'by_outcome': {outcome: n}, 'by_step': {1|2|3: n decided}, 'by_class': {subreason: {outcome: n}},
     'decided': {key: outcome}, 'usd', 'wall_secs', 'diode_run', 'refuter'}."""
    cx = Ctx(L, log, dry); start = cx.pending(); cls = {ks: L['rows'][ks]['subreason'] for ks in start}
    summary = {'app': cx.app, 'variant': cx.variant, 'rows': len(start), 'usd': 0.0}
    try:
        if C.harness_hash(cx.variant, cx.app) != L['harness']:
            log('harness changed since the ledger was made; verdicts are stale, nothing checked'); summary['error'] = 'harness changed'; return summary
        if 1 in steps: step_coverage(cx)
        if 2 in steps: step_diode(cx, diode_timeout, max_attempts, summary)
        if 3 in steps and cx.pending():
            if budget_usd > 0: summary['usd'] = round(step_refuter(cx, budget_usd, per_cluster_usd, model, max_clusters, summary), 4)
            else: log('step 3 refuter: no budget given, skipped')
    finally:
        shutil.rmtree(cx.tmp, ignore_errors=True)
    by = collections.Counter(cx.outcome.get(ks, 'unchanged') for ks in start)
    bc = collections.defaultdict(collections.Counter)
    for ks in start: bc[cls[ks]][cx.outcome.get(ks, 'unchanged')] += 1
    summary.update(by_outcome={o: by[o] for o in OUTCOMES if by[o]}, by_step=dict(collections.Counter(cx.step.values())),
                   by_class={c: dict(v) for c, v in bc.items()}, decided=dict(cx.outcome), wall_secs=round(time.time() - cx.t0, 1))
    return summary


def table(summary):
    out = [f"{summary['app']} ({summary['variant']}): {summary['rows']} closed rows checked, {summary.get('wall_secs', 0)} s, ${summary.get('usd', 0):.2f}"]
    cl = sorted(summary.get('by_class', {})); w = max([len(o) for o in OUTCOMES]) + 2
    out.append(f"  {'outcome':{w}s}" + ''.join(f'{c:>15s}' for c in cl) + f"{'total':>8s}")
    for o in OUTCOMES:
        out.append(f'  {o:{w}s}' + ''.join(f"{summary['by_class'][c].get(o, 0):15d}" for c in cl) + f"{summary.get('by_outcome', {}).get(o, 0):8d}")
    out.append(f"  decided by step: {summary.get('by_step', {})}")
    if summary.get('diode_run'): out.append(f"  targeted driver: {summary['diode_run']}")
    if summary.get('refuter'): out.append(f"  refuter: {summary['refuter']}")
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('app'); ap.add_argument('--steps', default='1,2'); ap.add_argument('--budget', type=float, default=0.0, help='USD for step 3')
    ap.add_argument('--dry-run', action='store_true', help='no driver run, no model call, no seed import, ledger not saved')
    ap.add_argument('--diode-timeout', type=int, default=900); ap.add_argument('--max-attempts', type=int, default=200)
    ap.add_argument('--per-cluster', type=float, default=0.75); ap.add_argument('--max-clusters', type=int, default=0)
    ap.add_argument('--model', default='claude-sonnet-5')
    ap.add_argument('--ledger-file', help='work on this ledger file instead of ledger/<app>.json (experiments)')
    A = ap.parse_args()
    lg = lambda *x: print(time.strftime('%H:%M:%S'), 'vcheck', *x, flush=True)
    L = json.load(open(A.ledger_file)) if A.ledger_file else ledger.load(A.app)
    s = check(L, steps=tuple(int(x) for x in A.steps.split(',')), budget_usd=A.budget, diode_timeout=A.diode_timeout, log=lg,
              dry=A.dry_run, max_attempts=A.max_attempts, per_cluster_usd=A.per_cluster, model=A.model, max_clusters=A.max_clusters)
    if not A.dry_run:
        if A.ledger_file:
            L['updated'] = ledger.now(); tmp = A.ledger_file + '.tmp'; json.dump(L, open(tmp, 'w'), indent=1); os.replace(tmp, A.ledger_file)
        else: ledger.save(L)
    print(table(s))
    if not A.dry_run and not A.ledger_file: ledger.show(L)


if __name__ == '__main__':
    main()
