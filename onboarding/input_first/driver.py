#!/usr/bin/env python3
"""driver.py <short> <variant> <stage...> [options]                                  input-first harness
Stages, run in the order given:
  setup    sandbox.make(short, variant, from): empty harness.c, src/, build.sh, check.sh, tests/ (refused when the
           sandbox exists, unless --force)
  phase1   the model writes harness.c from the brief (harness_brief.md, read at run time); after every round the
           driver restores src/, build.sh, check.sh from pristine/, runs ./build.sh + ./check.sh itself and feeds the
           tail of that output back. Stops when tools/last_check.json says ok, after --rounds, or at the app budget.
           A rerun continues after the recorded rounds (--rounds more).
  variant  make_variant.py <variant> <full> --harness sandbox/harness.c (from the app tree, or --from-variant), then the base seed corpus
           is replaced by sandbox/tests/ (the old corpus is in the old harness's input format)
  phase2   run_param.py <variant> <full> build committed afl (AFL++ from the harness's own tests), then check.sh
           --corpus over the AFL++ corpus (values per parameter) and over the crashes of every round (attribution).
           --post-only skips run_param.py.
  phase3   the one readout: branch directions covered / total of the library alone (basis A, harness excluded by the
           manifest ignore regex) under the AFL++ arm's merged profile
  status   what the phase*.json files say
Layout: /code/work/arms_param/<variant>/<full>/input_first/{sandbox/, tools/, pristine/, round_N/, prompt_rN.md,
result_rN.json, check_rN.txt, usage.json, phase1.json, variant.json, phase2.json, phase2_values.json,
phase2_crashes.json, phase2_crash_inputs/, phase3.json}. The AFL++ arm is <arm>/afl_s1: corpus/ (tests + every
round's queue, content-addressed), rounds/round<k>/{queue,crashes,hangs}, replay/merged.profdata, afl_arm.json.
--dry-run: print the model and run_param commands, run nothing (phase3: compute and print, write nothing).
"""
import argparse, collections, glob, hashlib, json, os, re, shutil, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..')); DP = f'{ROOT}/variant'; IL = os.path.join(os.path.dirname(HERE), 'incremental_loop')
sys.path.append(ROOT)
from util.paths import BENCHMARK_APPS, WORK_DIR, run_cwd  # noqa: E402
from util import launch  # noqa: E402
from util import run_settings  # noqa: E402
from util.machine import jobs as machine_jobs  # noqa: E402
PY = sys.executable; AP = f'{WORK_DIR}/arms_param'; PARAM = f'{WORK_DIR}/param'
STAGES = ('setup', 'phase1', 'variant', 'phase2', 'phase3', 'status')
sys.path.insert(0, HERE); sys.path.append(DP)
import llm_limit  # noqa: E402

ap = argparse.ArgumentParser(usage='driver.py <short> <variant> <stage...> [options]')
ap.add_argument('short'); ap.add_argument('variant'); ap.add_argument('stages', nargs='+', choices=STAGES)
ap.add_argument('--rounds', type=int, default=4)
ap.add_argument('--model', default='claude-opus-5-5')
ap.add_argument('--max-usd-per-round', type=float, default=10.0)
ap.add_argument('--claude', default=llm_limit.CLAUDE)
ap.add_argument('--from-variant', help='take the library and base/ from this variant of the work area, not from the app tree')
ap.add_argument('--afl-jobs', type=int, default=machine_jobs(16), help='phase2: afl-fuzz instances per round (one main + secondaries; AFL_ARM_JOBS for run_afl_arm_on.py)')
ap.add_argument('--afl-round-secs', type=int, help='phase2: seconds per AFL++ round (default: the manifest value, 600)')
ap.add_argument('--afl-max-rounds', type=int, help='phase2: stop AFL++ after this many rounds (default: the manifest value)')
ap.add_argument('--post-only', action='store_true', help='phase2: skip run_param.py, redo the corpus / crash checks and phase2.json')
ap.add_argument('--force', action='store_true', help='setup: over an existing sandbox; variant: without a passed phase 1')
ap.add_argument('--dry-run', action='store_true')
A = ap.parse_args()
short, V = A.short, A.variant
FULL = f'tractor-{short}_flipper_test'
ARMS = f'{AP}/{V}/{FULL}'; IF = f'{ARMS}/input_first'; SB = f'{IF}/sandbox'; TOOLS = f'{IF}/tools'; PRISTINE = f'{IF}/pristine'
AFL = f'{ARMS}/afl_s1'; USAGE = f'{IF}/usage.json'; LAST = f'{TOOLS}/last_check.json'
cfg = run_settings.load()
cfg = {**{k: v for k, v in cfg['defaults'].items() if k != 'afl'}, **cfg['apps'][FULL]}


def log(*x): print(time.strftime('%H:%M:%S'), 'input-first', V, short, *x, flush=True)
def jload(p, default=None):
    try: return json.load(open(p))
    except Exception: return default
def jdump(x, p): json.dump(x, open(p, 'w'), indent=1)
def files(d): return sorted(f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f)) and not f.endswith('.calcs')) if os.path.isdir(d) else []


def sh(cmd, timeout=3600, cwd=None, env=None):
    d = launch.run(cmd, cwd=cwd or os.getcwd(), capture=True, timeout=timeout, env=env)
    if d.timed_out: return -9, 'TIMEOUT after %d s: %s\n' % (timeout, ' '.join(cmd)) + (d.out or '')[-3000:]
    return d.rc, d.out + d.err


def tree_hash(d):
    h = hashlib.sha256()
    for p in sorted(glob.glob(os.path.join(d, '**', '*'), recursive=True)):
        if os.path.isfile(p): h.update(p[len(d):].encode()); h.update(open(p, 'rb').read())
    return h.hexdigest()


def hname():
    s = jload(f'{IF}/setup.json') or {}
    arch = f'{PARAM}/{A.from_variant}/archives/{FULL}' if A.from_variant else f'{BENCHMARK_APPS}/hybrid/archives/{FULL}'
    return s.get('hname') or FULL + ('.cpp' if os.path.exists(f'{arch}/{FULL}.cpp') else '.c')


# ---------------------------------------------------------------- setup
def setup():
    if os.path.exists(SB) and not A.force: sys.exit(f'{SB} exists; --force to make it again')
    if A.dry_run: print(f'DRY: sandbox.make({short!r}, {V!r}, from_variant={A.from_variant!r})'); return
    import sandbox
    r = sandbox.make(short, V, from_variant=A.from_variant, force=A.force)
    jdump({k: r.get(k) for k in ('if_dir', 'sandbox', 'tools', 'hname', 'app')}, f'{IF}/setup.json')
    assert os.path.realpath(r['sandbox']) == os.path.realpath(SB), (r['sandbox'], SB)
    log('sandbox ready at', SB)
    # the tools must build before any model call: an empty program through ./build.sh (coverage build and checked build)
    open(f'{SB}/harness.c', 'w').write('int main(int argc, char **argv) { (void)argc; (void)argv; return 0; }\n')
    rc, out = sh(['./build.sh'], cwd=SB); open(f'{SB}/harness.c', 'w').close()
    for f in ('harness_cov', 'harness_chk'):
        if os.path.exists(f'{SB}/{f}'): os.remove(f'{SB}/{f}')
    if rc: sys.exit('setup: TOOLING FAULT, an empty harness does not build:\n' + out[-3000:])


# ---------------------------------------------------------------- phase 1
def guard():
    """Restore src/, build.sh, check.sh from pristine/ if the model changed them; return the violations."""
    bad = []
    if tree_hash(f'{SB}/src') != tree_hash(f'{PRISTINE}/src'):
        bad.append('src/'); shutil.rmtree(f'{SB}/src', ignore_errors=True); shutil.copytree(f'{PRISTINE}/src', f'{SB}/src')
    for f in ('build.sh', 'check.sh'):
        p = f'{SB}/{f}'
        if not os.path.isfile(p) or open(p, 'rb').read() != open(f'{PRISTINE}/{f}', 'rb').read():
            bad.append(f); shutil.copy(f'{PRISTINE}/{f}', p); os.chmod(p, 0o755)
    return bad


def check(extra=()):
    """Authoritative ./build.sh + ./check.sh; -> (last_check.json dict or None, text). A stale report is never read."""
    if os.path.exists(LAST): os.remove(LAST)
    rc, bout = sh(['./build.sh'], cwd=SB)
    if rc: return None, 'BUILD FAILED (./build.sh exit %d):\n%s' % (rc, bout[-6000:])
    rc, cout = sh(['./check.sh', *extra], cwd=SB)
    rep = jload(LAST)
    if rep is None: return None, 'CHECK FAILED (./check.sh exit %d, no report):\n%s' % (rc, cout[-6000:])
    if not extra and bool(rep.get('ok')) != (rc == 0): rep['ok'] = False; rep.setdefault('failures', []).append('check.sh exit status %d disagrees with its report' % rc)
    return rep, cout


def feedback_text(rnd, rep, text, bad):
    s = f'\n\nFeedback from the driver after round {rnd} (it rebuilt and re-ran ./check.sh itself; harness.c, tests/ and NOTES.md are as you left them):\n'
    if bad: s += f'You changed {", ".join(bad)}; those changes were reverted.\n'
    s += text[-6000:] + '\n'
    if rep is None: s += 'The hard checks FAIL: ' + text.split(':')[0].split(' (')[0].lower() + '. Fix that first.\n'
    else: s += 'The hard checks FAIL: ' + ('; '.join(str(x) for x in (rep.get('failures') or [])[:12]) or 'see the report above') + '.\n'
    return s


def claude_cmd(prompt):
    return [A.claude, '-p', prompt, '--output-format', 'json', '--model', A.model,
            '--no-session-persistence', '--max-budget-usd', str(A.max_usd_per_round),
            '--allowedTools', 'Read', 'Glob', 'Grep', 'Write', 'Edit',
            'Bash(./build.sh:*)', 'Bash(./check.sh:*)', 'Bash(./harness_cov:*)', 'Bash(./harness_chk:*)',
            'Bash(python3:*)', 'Bash(ls:*)', 'Bash(od:*)', 'Bash(xxd:*)', 'Bash(cat:*)', 'Bash(head:*)',
            'Bash(tail:*)', 'Bash(wc:*)', 'Bash(mkdir:*)', 'Bash(cp:*)', 'Bash(diff:*)', 'Bash(grep:*)',
            'Bash(printf:*)', 'Bash(echo:*)',
            '--disallowedTools', 'Agent', 'Task', 'WebSearch', 'WebFetch', 'NotebookEdit']


def claude_round(rnd, prompt):
    open(f'{IF}/prompt_r{rnd}.md', 'w').write(prompt)
    raw, err, rc, wall, retries = llm_limit.run_cli(claude_cmd(prompt), SB, 5400, log)
    open(f'{IF}/result_r{rnd}.json', 'w').write(raw or err)
    try: res = json.loads(raw)
    except Exception: res = {'usage': {}, 'is_error': True, 'result': (err or raw)[:500]}
    llm_limit.add_cost(res.get('total_cost_usd'), '%s/%s/IF r%d' % (V, FULL, rnd))
    u = res.get('usage', {}) or {}
    return {'round': rnd, 'model': A.model, 'wall_secs': wall, 'rc': rc, 'limit_retries': retries,
            'input_tokens': u.get('input_tokens', 0), 'output_tokens': u.get('output_tokens', 0),
            'cache_read_input_tokens': u.get('cache_read_input_tokens', 0),
            'cache_creation_input_tokens': u.get('cache_creation_input_tokens', 0),
            'cost_usd': res.get('total_cost_usd'), 'turns': res.get('num_turns'), 'is_error': bool(res.get('is_error')),
            'denials': len(res.get('permission_denials') or []), 'reply': (res.get('result') or '')[:400]}


def snapshot(rnd):
    d = f'{IF}/round_{rnd}'; shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for f in ('harness.c', 'NOTES.md', 'CONSTANTS', 'CONSTANTS.md', 'tests'):
        p = f'{SB}/{f}'
        if os.path.isdir(p): shutil.copytree(p, f'{d}/{f}')
        elif os.path.exists(p): shutil.copy(p, d)
    return d


def tool_fault(text):
    """The build fails, and no compiler error is in harness.c: the fault is in the tools, more rounds cannot fix it."""
    errs = re.findall(r'^(\S+?):\d+:\d+: (?:fatal )?error', text, re.M)
    return bool(errs) and not any(e.endswith('harness.c') for e in errs)


def phase1():
    if not A.dry_run: llm_limit.require_auth(log, A.claude)
    brief = open(f'{HERE}/harness_brief.md').read().rstrip('\n')
    if A.dry_run:
        print(f'DRY (cwd {SB}, up to {A.rounds} rounds): ' + ' '.join(claude_cmd(f'<harness_brief.md, {len(brief)} chars, + driver feedback>'))); return
    if not os.path.isdir(SB): sys.exit(f'no sandbox at {SB}: run setup first')
    usage = jload(USAGE) or {'app': FULL, 'variant': V, 'model': A.model, 'rounds': []}
    n0, feedback, passed, final = len(usage['rounds']), '', False, None
    if n0:   # a rerun: the state the last round left decides where to go on
        rep, text = check(); passed = bool(rep and rep['ok']); final = n0
        feedback = feedback_text(n0, rep, text, []); log(f'continuing after round {n0}: ok={passed}')
    for rnd in range(n0 + 1, n0 + A.rounds + 1):
        if passed or llm_limit.over_budget(log, FULL, V): break
        rec = claude_round(rnd, brief + feedback)
        bad = guard()
        rep, text = check()
        open(f'{IF}/check_r{rnd}.txt', 'w').write(text)
        snapshot(rnd); final = rnd; passed = bool(rep and rep['ok'])
        rec.update(violations=bad, ok=passed, build_ok=rep is not None,
                   check={k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in (rep or {}).items()})
        usage['rounds'].append(rec); jdump(usage, USAGE)
        log(f"round {rnd}: ok={passed} failures {rep and len(rep.get('failures') or [])} inputs {rep and rep.get('inputs')} "
            f"${rec['cost_usd']} {rec['turns']} turns {rec['wall_secs']} s viol {bad}")
        if rec['is_error'] and not rec['cost_usd']: log('CLI error', rec['reply']); break
        if rep is None and tool_fault(text): log('TOOLING FAULT: the build fails outside harness.c; stopping, no further rounds\n' + text[-1500:]); break
        feedback = feedback_text(rnd, rep, text, bad)
    cost = round(sum(r.get('cost_usd') or 0 for r in usage['rounds']), 2)
    jdump({'passed': passed, 'rounds': len(usage['rounds']), 'cost_usd_total': cost, 'final_round': final}, f'{IF}/phase1.json')
    log(f"phase 1: {'PASSED' if passed else 'NOT passed'} after {len(usage['rounds'])} round(s), ${cost}")
    if not passed: sys.exit(3)


# ---------------------------------------------------------------- variant
def variant():
    p1 = jload(f'{IF}/phase1.json')
    if not (p1 and p1.get('passed')) and not A.force and not A.dry_run: sys.exit('phase 1 has not passed (phase1.json); --force to build the variant anyway')
    sd = cfg.get('seed_dir', 'corpus'); base = f'{PARAM}/{V}/apps/{FULL}/base/analysis'; corpus = f'{base}/{sd}'
    cmd = [PY, f'{DP}/make_variant.py', V, FULL, '--harness', f'{SB}/harness.c', '--harness-name', hname(), '--seed-dir', sd]
    if A.from_variant: cmd += ['--from-variant', A.from_variant]
    if A.dry_run: print('DRY:', ' '.join(cmd)); print(f'DRY: replace the files of {corpus} with those of {SB}/tests'); return
    tests = files(f'{SB}/tests')
    if not tests: sys.exit(f'{SB}/tests is empty: nothing to seed AFL++ with')
    # a seed that kills the harness leaves no profile (the AFL arm's baseline replay refuses the pool) and stops afl-fuzz's dry run
    env = dict(os.environ, LLVM_PROFILE_FILE='/dev/null'); dropped = []
    if not os.path.exists(f'{SB}/harness_cov'): sh(['./build.sh'], cwd=SB)
    for f in list(tests):
        rc, _ = sh([f'{SB}/harness_cov', f'{SB}/tests/{f}'], timeout=20, cwd=SB, env=env)
        if rc < 0 or rc > 128: dropped.append([f, rc]); tests.remove(f)
    if not tests: sys.exit('every tests/ input crashes or hangs the harness')
    rc, out = sh(cmd, cwd=run_cwd()); log(out.strip())
    if rc: sys.exit('make_variant failed')
    old = files(corpus)
    for f in os.listdir(corpus):   # the from-variant's seeds (and any .calcs) are in the old harness's input format
        p = f'{corpus}/{f}'; shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    for f in tests:   # one extension for the pool: the AFL arm names every corpus file after the first seed's
        shutil.copy(f'{SB}/tests/{f}', f'{corpus}/{f}' + ('' if os.path.splitext(f)[1] else '.bin'))
    other = sorted(x for x in os.listdir(base) if x != sd)
    if other: log(f'NOTE: {base} also holds {other} (copied from {A.from_variant}, untouched): check they do not refer to the old seeds')
    nested = [x for x in os.listdir(f'{SB}/tests') if os.path.isdir(f'{SB}/tests/{x}')]
    if nested: log(f'NOTE: tests/ subdirectories are not seeds: {nested}')
    if os.path.exists(f'{ARMS}/status.json'): os.remove(f'{ARMS}/status.json')   # as llm_harness.py: a stale record of an older build of this variant
    jdump({'from_variant': A.from_variant, 'harness': f'{PARAM}/{V}/archives/{FULL}/{hname()}',
           'harness_sha256': hashlib.sha256(open(f'{SB}/harness.c', 'rb').read()).hexdigest(), 'corpus': corpus,
           'seeds': len(tests), 'seeds_replaced': len(old), 'dropped_crashing_tests': dropped, 'base_other': other,
           'phase1_passed': bool(p1 and p1.get('passed'))}, f'{IF}/variant.json')
    log(f'variant {V}: harness installed, {len(old)} old seeds replaced by {len(tests)} tests' + (f', {len(dropped)} crashing tests dropped {dropped}' if dropped else ''))


# ---------------------------------------------------------------- phase 2
def corpus_check(inputs, out_json, out_txt):
    if not os.path.exists(f'{SB}/harness_cov'): sh(['./build.sh'], cwd=SB)
    if os.path.exists(LAST): os.remove(LAST)
    rc, text = sh(['./check.sh', '--corpus', '--inputs', inputs], cwd=SB, timeout=4 * 3600)
    open(out_txt, 'w').write(text)
    rep = jload(LAST)
    if rep is None: log(f'check.sh --corpus over {inputs} left no report (exit {rc}); see {out_txt}'); return None
    shutil.copy(LAST, out_json); return rep


def collect_crashes(dst):
    """Every round's crashes snapshot, content-deduplicated (afl_out/default/crashes only holds the last round's:
    afl-fuzz renames it on each resume). -> (files, distinct, by signal, hangs)"""
    shutil.rmtree(dst, ignore_errors=True); os.makedirs(dst); seen = set(); n = 0; sig = collections.Counter()
    for p in sorted(glob.glob(f'{AFL}/rounds/round*/crashes/id:*')):
        n += 1; h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
        if h in seen: continue
        seen.add(h); m = re.search(r'sig:(\d+)', p); sig[m.group(1) if m else '?'] += 1
        shutil.copy(p, f"{dst}/{os.path.basename(os.path.dirname(os.path.dirname(p)))}_{os.path.basename(p)}")
    return n, len(seen), dict(sig), len(glob.glob(f'{AFL}/rounds/round*/hangs/id:*'))


def phase2():
    lg = f'{AP}/logs/{V}_chain.{short}.log'
    cmd = ['nice', '-n', '10', PY, f'{DP}/run_param.py', V, FULL, 'build', 'committed', 'afl']
    if A.dry_run:
        print(f'DRY: {" ".join(cmd)} >> {lg} 2>&1   (RP_AFL_SEED_POOL unset)')
        print(f'DRY: (cwd {SB}) ./check.sh --corpus --inputs {AFL}/corpus ; ./check.sh --corpus --inputs {IF}/phase2_crash_inputs'); return
    rc = None
    if not A.post_only:
        if not os.path.exists(f'{IF}/variant.json') and not A.force: sys.exit('no variant.json: run the variant stage first')
        os.makedirs(os.path.dirname(lg), exist_ok=True)
        env = {k: v for k, v in os.environ.items() if k != 'RP_AFL_SEED_POOL'}   # AFL++ starts from the harness's own tests only
        env['AFL_ARM_JOBS'] = str(A.afl_jobs)
        if A.afl_round_secs: env['RP_AFL_ROUND_SECS'] = str(A.afl_round_secs)
        if A.afl_max_rounds: env['RP_AFL_MAX_ROUNDS'] = str(A.afl_max_rounds)
        env['RP_SKIP_AFL_INGEST'] = '1'
        log(f'run_param.py build committed afl ({A.afl_jobs} afl-fuzz instances) ->', lg)
        with open(lg, 'a') as f: rc = launch.run(cmd, cwd=run_cwd(), stdout=f, stderr=subprocess.STDOUT, env=env).rc
    st = jload(f'{ARMS}/status.json') or {}; rec = jload(f'{AFL}/afl_arm.json') or {}
    out = {'run_param_rc': rc, 'log': lg, 'build_rc': (st.get('build') or {}).get('rc'), 'committed_measure': st.get('committed_measure'),
           'afl_rc': (st.get('afl') or {}).get('rc'), 'afl_wall_secs': (st.get('afl') or {}).get('wall_secs'),
           'afl_stop_reason': rec.get('stop_reason'), 'afl_protocol': rec.get('protocol'),
           'rounds': [{'round': r['round'], 'pool_files': r.get('pool_files'), 'covered': r['measurement'].get('branch_covered'),
                       'total': r['measurement'].get('branch_count'), 'snapshot': r.get('snapshot')} for r in rec.get('rounds', [])],
           'corpus_dir': f'{AFL}/corpus', 'corpus': len(files(f'{AFL}/corpus')), 'profdata': f'{AFL}/replay/merged.profdata'}
    if os.path.exists(f'{AFL}/FAILED'): out['failed'] = open(f'{AFL}/FAILED').read().strip()[:1000]
    if out['afl_rc'] != 0 or not rec.get('stop_reason') or not out['corpus']:
        out.setdefault('failed', 'the afl stage did not finish (build / committed / afl): see the log'); jdump(out, f'{IF}/phase2.json')
        log('phase 2 FAILED:', out['failed'][:300]); sys.exit(2)
    vals = corpus_check(f'{AFL}/corpus', f'{IF}/phase2_values.json', f'{IF}/phase2_values.txt')
    cdir = f'{IF}/phase2_crash_inputs'; n, distinct, sig, hangs = collect_crashes(cdir)
    out['crashes'] = {'files': n, 'distinct': distinct, 'by_signal': sig, 'inputs_dir': cdir}; out['hangs'] = hangs
    if distinct:
        cr = corpus_check(cdir, f'{IF}/phase2_crashes.json', f'{IF}/phase2_crashes.txt')
        if cr: out['crashes'].update(checked=cr.get('inputs'), harness_defects=len(cr.get('harness_defects') or []), library_crashes=len(cr.get('library_crashes') or []))
    else: jdump({'ok': True, 'mode': 'corpus', 'inputs': 0, 'harness_defects': [], 'library_crashes': []}, f'{IF}/phase2_crashes.json')
    if vals: out['corpus_check'] = {'inputs': vals.get('inputs'), 'harness_defects': len(vals.get('harness_defects') or []),
                                    'library_crashes': len(vals.get('library_crashes') or []), 'nondeterministic': len(vals.get('nondeterministic') or [])}
    jdump(out, f'{IF}/phase2.json')
    log(f"phase 2: AFL++ stop '{out['afl_stop_reason']}', corpus {out['corpus']}, crashes {distinct} distinct of {n} {sig}, hangs {hangs}")


# ---------------------------------------------------------------- phase 3
def _n(x):
    """Distinct-value count of one parameter / field entry of last_check.json (a number, a list of values, or a dict)."""
    if isinstance(x, dict):
        for k in ('distinct', 'values', 'n'):
            if k in x: return _n(x[k])
        return 0
    return len(x) if isinstance(x, (list, tuple)) else int(x or 0)


def api_summary(rep):
    """Assumed: functions = {name: {calls: n, params: {pname: distinct}}}, fields = {'struct.field': distinct}."""
    fns = rep.get('functions') or {}; called = 0; par = []
    for name, f in fns.items():
        f = f if isinstance(f, dict) else {'calls': f}
        called += bool(f.get('calls', f.get('called', f.get('count'))))
        ps = f.get('params', f.get('parameters')) or {}
        par += [(f'{name}.{p}', _n(x)) for p, x in (ps.items() if isinstance(ps, dict) else [(q.get('name'), q) for q in ps])]
    fl = [(k, _n(x)) for k, x in (rep.get('fields') or {}).items()]
    return {'functions_called': called, 'functions': len(fns), 'params_varied': sum(n > 1 for _, n in par), 'params': len(par),
            'fields_varied': sum(n > 1 for _, n in fl), 'fields': len(fl),
            'single_valued': sorted(k for k, n in par + fl if n <= 1)}


def basis_a():
    """incremental_loop/common with onboarding/inventory.py (basis A): input_first/inventory.py has the same module name."""
    keep = sys.modules.pop('inventory', None); path = list(sys.path)
    sys.path.insert(0, IL); import common
    sys.path[:] = path; sys.modules.pop('inventory', None)
    if keep: sys.modules['inventory'] = keep
    return common


def phase3():
    pd = f'{AFL}/replay/merged.profdata'
    if not os.path.exists(pd): sys.exit(f'no {pd}: the afl stage (run_param.py {V} {FULL} afl) writes it; run phase2')
    C = basis_a(); d = C.directions(V, short, pd); tot = d.totals
    st = jload(f'{ARMS}/status.json') or {}; m = st.get('afl_measure') or {}
    api = api_summary(jload(f'{IF}/phase2_values.json') or {})
    byf = collections.defaultdict(lambda: [0, 0])
    for k, c in d.items(): byf[k[5]][0] += c; byf[k[5]][1] += 1
    out = {'variant': V, 'app': FULL, 'profdata': pd, 'binary': C.binary(V, short), 'corpus': len(files(f'{AFL}/corpus')),
           'covered': tot.get('covered'), 'total': tot.get('count'), 'covered_union': sum(d.values()), 'files': sorted({k[0] for k in d}),
           'afl_measure': {k: m.get(k) for k in ('branch_covered', 'branch_count')},
           'from_variant_total': ((jload(f'{AP}/{A.from_variant}/{FULL}/status.json') or {}).get('afl_measure') or {}).get('branch_count'),
           'api': api,
           'by_function': [{'function': f, 'covered': c, 'total': t} for f, (c, t) in sorted(byf.items(), key=lambda x: (x[1][0] - x[1][1], x[0]))],
           'missed': [C.kstr(k) for k, c in sorted(d.items()) if not c]}
    if api['functions']:
        print(f"API ({out['corpus']} AFL++ corpus inputs): functions called {api['functions_called']}/{api['functions']}, "
              f"parameters with >1 value {api['params_varied']}/{api['params']}, struct fields with >1 value {api['fields_varied']}/{api['fields']}")
        if api['single_valued']: print('  single-valued:', ', '.join(api['single_valued'][:40]))
    else: print('API: no phase2_values.json (phase 2 check.sh --corpus)')
    print(f"directions, library alone ({', '.join(out['files'])}; basis A): {out['covered']}/{out['total']} covered "
          f"({100.0 * out['covered'] / max(1, out['total']):.1f}%), {len(out['missed'])} missed")
    if m and (m.get('branch_covered'), m.get('branch_count')) != (out['covered'], out['total']):
        print(f"  WARNING: the afl stage recorded {m.get('branch_covered')}/{m.get('branch_count')}: the profile is not the one it measured")
    if out['from_variant_total'] not in (None, out['total']):
        print(f"  NOTE: total differs from {A.from_variant} ({out['from_variant_total']}): the library was compiled differently")
    for r in out['by_function']:
        if r['covered'] < r['total']: print(f"  {r['function']:40s} {r['covered']:5d}/{r['total']:<5d} missed {r['total'] - r['covered']}")
    if A.dry_run: print('DRY: phase3.json not written'); return
    jdump(out, f'{IF}/phase3.json')


# ---------------------------------------------------------------- status
def status():
    p1, va, p2, p3 = (jload(f'{IF}/{f}.json') for f in ('phase1', 'variant', 'phase2', 'phase3'))
    print(f'{V} {short}: {IF}')
    if p1: print(f"  phase1  {'passed' if p1['passed'] else 'NOT passed'}, {p1['rounds']} round(s), final round {p1['final_round']}, ${p1['cost_usd_total']}")
    if va: print(f"  variant {va['seeds']} seeds from tests/ ({va['seeds_replaced']} replaced), harness {va['harness_sha256'][:12]}")
    if p2:
        c = p2.get('crashes') or {}
        print(f"  phase2  " + (f"FAILED: {p2['failed'][:200]}" if p2.get('failed') else
              f"AFL++ stop '{p2['afl_stop_reason']}' after {len(p2['rounds']) - 1} round(s), corpus {p2['corpus']}, crashes {c.get('distinct')} distinct "
              f"(harness defects {c.get('harness_defects', '-')}, library {c.get('library_crashes', '-')}), hangs {p2.get('hangs')}"))
    if p3:
        a = p3['api']
        print(f"  phase3  functions {a['functions_called']}/{a['functions']}, parameters varied {a['params_varied']}/{a['params']}, "
              f"fields varied {a['fields_varied']}/{a['fields']}; directions {p3['covered']}/{p3['total']}, {len(p3['missed'])} missed")
    if not any((p1, va, p2, p3)): print('  nothing recorded yet')


if __name__ == '__main__':
    for s in A.stages: {'setup': setup, 'phase1': phase1, 'variant': variant, 'phase2': phase2, 'phase3': phase3, 'status': status}[s]()
