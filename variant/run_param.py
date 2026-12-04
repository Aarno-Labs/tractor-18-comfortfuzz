"""Harness-variant arms for one app (levers 2.11 / 2.6 of diode_coverage_levers.md).

A variant is a work tree /code/work/param/<variant>/ holding its own
archives/<app> (the edited harness) and apps/<app>/base (seeds with the
parameter block prepended).  Everything is built and measured there, so the
pinned /code/work/hybrid tree and /code/work/arms stay untouched.

Arms under /code/work/arms_param/<variant>/<app>/:
  committed   base seeds, .calcs by an ingest-only driver pass (-fp parser)
  afl_s1      AFL++ (matrix protocol, seed 1) from the committed seeds
  diode       driver (fix5 config, matrix budget, id identity) from committed
  union       llvm-cov measure of committed + afl_s1 + diode/gen
  a2d         driver seeded from the afl_s1 corpus
Usage: run_param.py <variant> <app-dir-name> [stages...]
"""
import glob, hashlib, json, os, shutil, subprocess, sys, time, resource

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from util.gz_json import json_file_complete   # noqa: E402
from util.paths import LLVM_COV, WORK_DIR, run_cwd   # noqa: E402
from util import launch  # noqa: E402
from util import run_settings   # noqa: E402
from util.machine import jobs as machine_jobs  # noqa: E402
os.chdir(run_cwd())
PY = sys.executable

variant, app = sys.argv[1], sys.argv[2]
stages = set(sys.argv[3:]) or {'build', 'committed', 'afl', 'diode', 'union', 'a2d'}
# extra stages: 'llm' (llm_arm.py aimed at the union's untainted sites),
# 'final' (content union of committed + afl + diode/gen + llm/gen)
APP_HOME = '%s/param/%s/apps' % (WORK_DIR, variant)
ARMS = '%s/arms_param/%s/%s' % (WORK_DIR, variant, app)
man = run_settings.load()
defaults, apps = man['defaults'], man['apps']
cfg = {**{k: v for k, v in defaults.items() if k not in ('afl', 'diode', 'ad')},
       'diode': {**defaults['diode'], **apps[app].get('diode', {})},
       'afl': {**defaults['afl'], **apps[app].get('afl', {})}, **apps[app]}
d, a = cfg['diode'], cfg['afl']
if os.environ.get('RP_AFL_ROUND_SECS'): a['round_secs'] = int(os.environ['RP_AFL_ROUND_SECS'])
if os.environ.get('RP_AFL_MAX_ROUNDS'): a['max_rounds'] = int(os.environ['RP_AFL_MAX_ROUNDS'])
inst = os.path.join(APP_HOME, app, 'default')
build = os.path.join(inst, 'build', app)
binary = os.path.join(inst, 'install', 'bin', app)
os.makedirs(ARMS, exist_ok=True)
STATUS = os.path.join(ARMS, 'status.json')
status = json.load(open(STATUS)) if os.path.exists(STATUS) else {}

# Compiler flags and driver settings, from the manifest.
tc = run_settings.toolchain(man, variant, app)
LLM_ARGS = os.environ.get('LLM_ARM_ARGS', '').split()
# fast_trace: one try per seed, parse timeout, driver pool of traced seeds only.
INGEST_TIMEOUT = cfg['ingest_timeout']
FAST_TRACE = bool(cfg.get('fast_trace')) or os.environ.get('RP_FAST_TRACE') == '1'
RETRY_ARGS = ['--run-retries', '1'] if FAST_TRACE else []
# Parallel llvm-cov replay and sharded ingest; RP_PARALLEL=0 is the serial path.
PARALLEL = os.environ.get('RP_PARALLEL', '1') == '1'

env = {**os.environ}
env.pop('DONT_REMOVE_FILES', None)
env.update({'COMFORT_RUNNER': 'dfsan', 'DFSAN_COVERAGE': '1', 'OPT': '-O0',
            'APP_HOME': APP_HOME, 'PATH': tc['path'] + ':' + env['PATH'],
            'DFSAN_PARSE_EXTRA_ARGS': tc.get('parse_args', '-fp'), 'COMFORT_STRING_SAFE_BYTES': '1',
            'COMFORT_SOFT_LOOP_EXIT': '1', 'COMFORT_MODEL_STRLEN': '1',
            'COMFORT_MODEL_STRSTR': '1', 'DFSAN_PARSE_MEM_MB': '6144',
            'AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES': '1', 'AFL_SKIP_CPUFREQ': '1'})
if tc['cflags']: env['DFSAN_EXTRA_CFLAGS'] = tc['cflags']
if FAST_TRACE: env.setdefault('DFSAN_PARSE_TIMEOUT_S', '90')
if PARALLEL: env.setdefault('COVERAGE_REPLAY_JOBS', str(machine_jobs(8))); env.setdefault('COVERAGE_PROFILE_CACHE', WORK_DIR + '/arms_param/profcache')  # shared replay cache


def log(*x):
    print(time.strftime('%H:%M:%S'), variant, app, *x, flush=True)


def save(key, val):
    status[key] = val
    json.dump(status, open(STATUS, 'w'), indent=1)


def run(cmd, logp, timeout):
    t0 = time.time()
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    with open(logp, 'w') as f:
        f.write('+ ' + ' '.join(cmd) + '\n'); f.flush()
        d = launch.run(cmd, cwd=os.getcwd(), stdout=f, stderr=subprocess.STDOUT, env=env, timeout=timeout)
        rc, to = d.rc, d.timed_out
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return {'rc': rc, 'wall_secs': round(time.time() - t0, 1), 'timed_out': to,
            'max_rss_kb': max(r0, r1), 'log': logp}


def copy_seeds(src_dir, dst):
    shutil.rmtree(dst, ignore_errors=True); os.makedirs(dst)
    n = 0
    for f in sorted(os.listdir(src_dir)):
        p = os.path.join(src_dir, f)
        if os.path.isfile(p) and not f.endswith('.calcs'):
            shutil.copy(p, dst); n += 1
    return n


def afl_saturation_args(a):
    """Optional manifest keys of the AFL saturation extension, same as orchestrate.py."""
    out = []
    for key, flag in (('stop_window', '--stop-window'), ('stop_fraction', '--stop-fraction'),
                      ('max_wall_secs', '--max-wall-secs'), ('stop_directions', '--stop-directions')):
        if key in a: out += [flag, str(a[key])]
    return out


def afl_state_timeout(a):
    if a.get('max_rounds', 3): return a['round_secs'] * a['max_rounds'] + 3600
    return int(a.get('max_wall_secs') or 0) + a['round_secs'] + 3600


def ingest_parallel(pool, tag, shards):
    """Sharded ingest: the seeds of *pool* traced by *shards* ingest-only drivers at once, each on
    a hard-linked subset, .calcs linked back beside the seeds. Traces are per-seed files."""
    seeds = sorted(f for f in os.listdir(pool) if not f.endswith('.calcs') and os.path.isfile(os.path.join(pool, f))
                   and not os.path.exists(os.path.join(pool, f + '.calcs')))
    root = os.path.join(ARMS, 'ingest_shards_' + tag); shutil.rmtree(root, ignore_errors=True)
    procs, t0 = [], time.time()
    for k in range(shards):
        part = seeds[k::shards]
        if not part: continue
        d = os.path.join(root, 's%d' % k); os.makedirs(d)
        for f in part: os.link(os.path.join(pool, f), os.path.join(d, f))
        lg = open(os.path.join(root, 'ingest_s%d.log' % k), 'w')
        procs.append((launch.start([PY, ROOT + '/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'],
                                        '--instance', 'default', '-o', os.path.join(root, 'o%d' % k), '--max-attempts', '0',
                                        '--max-rounds', '1', '-s', d, '--site-identity', 'id'] + RETRY_ARGS,
                                       stdout=lg, stderr=subprocess.STDOUT, env=env, cwd=os.getcwd()), d))
    rc = 0
    for p, d in procs:
        try: rc = p.wait(timeout=max(60, INGEST_TIMEOUT - (time.time() - t0))) or rc
        except subprocess.TimeoutExpired: launch.stop(p); rc = -9
        for f in os.listdir(d):
            if f.endswith('.calcs') and not os.path.exists(os.path.join(pool, f)):
                os.link(os.path.join(d, f), os.path.join(pool, f))
    shutil.rmtree(root, ignore_errors=True)
    calcs = [f for f in os.listdir(pool) if f.endswith('.calcs')]
    r = {'rc': rc, 'wall_secs': round(time.time() - t0, 1), 'timed_out': rc == -9, 'shards': shards,
         'seeds': len([f for f in os.listdir(pool) if not f.endswith('.calcs')]), 'calcs': len(calcs)}
    log('ingest (parallel x%d)' % shards, tag, rc, r['wall_secs'], 's', len(calcs), '/', r['seeds'])
    return r


def ingest(pool, tag):
    """Ingest-only driver pass: writes .calcs beside each seed in *pool*."""
    if PARALLEL: return ingest_parallel(pool, tag, int(os.environ.get('RP_INGEST_SHARDS') or machine_jobs(8)))
    scratch = os.path.join(ARMS, 'ingest_scratch_' + tag)
    shutil.rmtree(scratch, ignore_errors=True); os.makedirs(scratch)
    rep = os.path.join(ARMS, 'ingest_%s.json' % tag)
    r = run([PY, ROOT + '/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'],
             '--instance', 'default', '-o', scratch, '--max-attempts', '0',
             '--max-rounds', '1', '-s', pool, '--site-identity', 'id',
             '--report-json', rep] + RETRY_ARGS, os.path.join(ARMS, 'ingest_%s.log' % tag), INGEST_TIMEOUT)
    seeds = [f for f in os.listdir(pool) if not f.endswith('.calcs')]
    calcs = [f for f in os.listdir(pool) if f.endswith('.calcs')]
    r.update(seeds=len(seeds), calcs=len(calcs))
    shutil.rmtree(scratch, ignore_errors=True)
    log('ingest', tag, r['rc'], r['wall_secs'], 's', len(calcs), '/', len(seeds))
    return r


def measure(arm, src_dirs):
    os.makedirs(arm, exist_ok=True)
    jo = os.path.join(arm, 'measure.json')
    if os.path.exists(jo): os.remove(jo)
    cmd = [PY, ROOT + '/experiments/coverage_driver/stage_measure.py', cfg['info'], '--arm-dir', arm,
           '--llvm-cov', LLVM_COV, '--json-out', jo]
    if cfg.get('ignore_regex'): cmd += ['--ignore-source-regex', cfg['ignore_regex']]
    for sd in src_dirs: cmd += ['--src-dir', sd]
    r = run(cmd, os.path.join(arm, 'measure.log'), 7200)
    m = json.load(open(jo))['measurement'] if os.path.exists(jo) else None
    log('measure', os.path.basename(arm), m and m.get('branch_covered'), '/', m and m.get('branch_count'))
    return r, m


def traced_only(pool, dst):
    """Hard-linked copy of *pool* holding only seeds with a complete .calcs (FAST_TRACE driver pool)."""
    shutil.rmtree(dst, ignore_errors=True); os.makedirs(dst); n = 0
    for f in os.listdir(pool):
        q = os.path.join(pool, f); c = q + '.calcs'
        if f.endswith('.calcs') or not os.path.isfile(q) or not os.path.exists(c) or os.path.getsize(c) < 2: continue
        if not json_file_complete(c): continue
        os.link(q, os.path.join(dst, f)); os.link(c, os.path.join(dst, f + '.calcs')); n += 1
    log('traced-only driver pool', dst, n, 'seeds')
    return dst


def driver(seed_pool, arm, tag):
    shutil.rmtree(arm, ignore_errors=True); os.makedirs(os.path.join(arm, 'gen'))
    if FAST_TRACE: seed_pool = traced_only(seed_pool, arm + '_seedpool')
    src = cfg['cert_sources'][0]
    cov_src = sorted(glob.glob(os.path.join(build, src)))[0] if '*' in src else os.path.join(build, src)
    r = run([PY, ROOT + '/experiments/coverage_driver/run_coverage_driver_on.py', cfg['info'],
             '--instance', 'default', '--max-prefix', str(d['max_prefix']),
             '--max-attempts', str(d['max_attempts']), '--solver-timeout', str(d['solver_timeout']),
             '--max-rounds', str(d['max_rounds']), '--cov-binary', binary,
             '--cov-profdata', os.path.join(ARMS, 'committed', 'replay', 'merged.profdata'),
             '--cov-source', cov_src, '--llvm-cov', LLVM_COV,
             '--site-identity', 'id', '-s', seed_pool, '-o', os.path.join(arm, 'gen'),
             '--save-outcomes', os.path.join(arm, 'solver_outcomes.json'),
             '--report-json', os.path.join(arm, 'driver_report.json')]
            + (['--retarget-carried'] if tc['retarget'] else [])
            + (['--round-attempts', str(tc['round_attempts'])] if tc.get('round_attempts') else [])
            + (['--attempt-timeout', str(tc['attempt_timeout'])] if tc.get('attempt_timeout') else []) + RETRY_ARGS
            + cfg.get('driver_args', []),
            os.path.join(arm, 'driver.log'), 10800)
    log(tag, 'driver', r['rc'], r['wall_secs'], 's', 'TIMED OUT, salvaging gen' if r['timed_out'] else '')
    save(tag + '_driver', r)
    if r['rc'] == 0 or r['timed_out']:
        # a driver killed at the wall-clock cap leaves valid seeds: measured, flagged partial
        save(tag + '_ingest_gen', ingest(os.path.join(arm, 'gen'), tag + '_gen'))
        if r['timed_out']: save(tag + '_partial', True); r = {**r, 'rc': 0, 'partial': True}
    return r


def nm_count(exe, needle):
    out = subprocess.run(['nm', exe], capture_output=True, text=True).stdout
    return sum(1 for l in out.splitlines() if needle.lower() in l.lower())


P = {k: os.path.join(ARMS, 'pool_' + k) for k in ('committed', 'afl', 'seq')}

if 'build' in stages:
    r = run([PY, ROOT + '/experiments/initial/prepare.py', cfg['info'], '-F'],
            os.path.join(ARMS, 'build.log'), 3600)
    gates = {'dfsan': nm_count(binary, 'dfsan'), 'llvm_prf': nm_count(binary, '__llvm_prf')}
    hsrc = [os.path.join(build, app + ext) for ext in ('.c', '.cpp') if os.path.exists(os.path.join(build, app + ext))]
    if not hsrc:   # single-file apps (minilisp): the harness is the library file
        hsrc = sorted(glob.glob(os.path.join(build, '*.c')))
    hh = hashlib.sha256()
    for hp in hsrc: hh.update(open(hp, 'rb').read())
    r.update(gates=gates, sha256=hashlib.sha256(open(binary, 'rb').read()).hexdigest(),
             harness_sha256=hh.hexdigest(), harness_files=[os.path.basename(h) for h in hsrc],
             toolchain=tc)
    log('build', r['rc'], r['wall_secs'], 's', gates)
    save('build', r)
    if r['rc'] != 0 or not all(gates.values()): sys.exit(1)

if 'committed' in stages:
    n = copy_seeds(os.path.join(inst, 'analysis', cfg['seed_dir']), P['committed'])
    log('pool committed', n, 'seeds'); save('pool_committed', {'seeds': n})
    save('ingest_committed', ingest(P['committed'], 'committed'))
    arm = os.path.join(ARMS, 'committed'); os.makedirs(arm, exist_ok=True)
    mr, m = measure(arm, [P['committed']]); save('committed_measure', m)

if 'afl' in stages:
    arm = os.path.join(ARMS, 'afl_s1')
    shutil.rmtree(arm, ignore_errors=True)
    r = run([PY, ROOT + '/experiments/coverage_driver/run_afl_arm_on.py', cfg['info'],
             '-s', os.environ.get('RP_AFL_SEED_POOL') or P['committed'], '--afl-seed', '1', '--arm-dir', arm, '--overwrite',   # RP_AFL_SEED_POOL: another seed pool than the committed one
             '--rebuild-afl', '--round-secs', str(a['round_secs']), '--max-rounds', str(a['max_rounds']),
             '--ignore-source-regex', cfg.get('ignore_regex') or '', '--llvm-cov', LLVM_COV]
            + afl_saturation_args(a),
            os.path.join(ARMS, 'afl.log'), afl_state_timeout(a))
    log('afl', r['rc'], r['wall_secs'], 's'); save('afl', r)
    if r['rc'] == 0:
        n = copy_seeds(os.path.join(arm, 'corpus'), P['afl'])
        save('pool_afl', {'seeds': n})
        if os.environ.get('RP_SKIP_AFL_INGEST') != '1':   # input-first phases do not use the traces, which are large
            save('ingest_afl', ingest(P['afl'], 'afl'))
        try:
            rec = json.load(open(os.path.join(arm, 'afl_arm.json')))
            save('afl_measure', rec['rounds'][-1]['measurement'])
            save('afl_stop_reason', rec.get('stop_reason'))
        except Exception as e:
            save('afl_measure', {'error': str(e)})

if 'reingest_afl' in stages:
    # re-run the AFL-corpus trace pass without re-running AFL++ (valid .calcs are kept)
    for f in os.listdir(P['afl']):
        q = os.path.join(P['afl'], f)
        if f.endswith('.calcs') and (os.path.getsize(q) < 2 or not json_file_complete(q)):
            os.remove(q)
    save('ingest_afl', ingest(P['afl'], 'afl'))

if 'diode' in stages:
    arm = os.path.join(ARMS, 'diode')
    r = driver(P['committed'], arm, 'diode')
    if r['rc'] == 0:
        mr, m = measure(arm, [P['committed'], os.path.join(arm, 'gen')]); save('diode_measure', m)

if 'union' in stages:
    arm = os.path.join(ARMS, 'union'); os.makedirs(arm, exist_ok=True)
    mr, m = measure(arm, [P['committed'], P['afl'], os.path.join(ARMS, 'diode', 'gen')])
    save('union_measure', m)

if 'a2d' in stages:
    arm = os.path.join(ARMS, 'a2d')
    r = driver(P['afl'], arm, 'a2d')
    if r['rc'] == 0:
        mr, m = measure(arm, [P['afl'], os.path.join(arm, 'gen')]); save('a2d_measure', m)

if 'a2d_measure' in stages:
    # salvage for a chain whose a2d driver was killed at the cap before this fix: ingest + measure gen
    arm = os.path.join(ARMS, 'a2d')
    save('a2d_ingest_gen', ingest(os.path.join(arm, 'gen'), 'a2d_gen')); save('a2d_partial', True)
    mr, m = measure(arm, [P['afl'], os.path.join(arm, 'gen')]); save('a2d_measure', m)

def union_pool(dst, src_dirs, exclude_dirs=()):
    """Content-addressed union of the seeds in *src_dirs* (with their .calcs when present), minus any
    content already in *exclude_dirs*. Returns the number of seeds written."""
    def h(path):
        return hashlib.sha256(open(path, 'rb').read()).hexdigest()
    seen = set()
    for ed in exclude_dirs:
        if os.path.isdir(ed):
            for f in os.listdir(ed):
                q = os.path.join(ed, f)
                if os.path.isfile(q) and not f.endswith('.calcs'): seen.add(h(q))
    shutil.rmtree(dst, ignore_errors=True); os.makedirs(dst)
    n = 0
    for sd in src_dirs:
        if not os.path.isdir(sd): continue
        for f in sorted(os.listdir(sd)):
            q = os.path.join(sd, f)
            if not os.path.isfile(q) or f.endswith('.calcs'): continue
            hh = h(q)
            if hh in seen: continue
            seen.add(hh)
            name = hh[:16] + os.path.splitext(f)[1]
            shutil.copy(q, os.path.join(dst, name))
            if os.path.exists(q + '.calcs'): os.link(q + '.calcs', os.path.join(dst, name + '.calcs'))   # hard link: a .calcs can be hundreds of MB
            n += 1
    return n


def carry_calcs(pool, src_dirs):
    """Copy .calcs from *src_dirs* onto content-identical seeds in *pool* (saves re-tracing)."""
    byhash = {}
    for sd in src_dirs:
        if not os.path.isdir(sd): continue
        for f in os.listdir(sd):
            q = os.path.join(sd, f)
            if os.path.isfile(q) and not f.endswith('.calcs') and os.path.exists(q + '.calcs'):
                byhash[hashlib.sha256(open(q, 'rb').read()).hexdigest()] = q + '.calcs'
    n = 0
    for f in os.listdir(pool):
        q = os.path.join(pool, f)
        if f.endswith('.calcs') or not os.path.isfile(q) or os.path.exists(q + '.calcs'): continue
        c = byhash.get(hashlib.sha256(open(q, 'rb').read()).hexdigest())
        if c: os.link(c, q + '.calcs'); n += 1
    return n


def afl_arm(seed_pool, arm, tag):
    shutil.rmtree(arm, ignore_errors=True)
    r = run([PY, ROOT + '/experiments/coverage_driver/run_afl_arm_on.py', cfg['info'],
             '-s', seed_pool, '--afl-seed', '1', '--arm-dir', arm, '--overwrite',
             '--rebuild-afl', '--round-secs', str(a['round_secs']), '--max-rounds', str(a['max_rounds']),
             '--ignore-source-regex', cfg.get('ignore_regex') or '', '--llvm-cov', LLVM_COV]
            + afl_saturation_args(a), os.path.join(ARMS, tag + '.log'), afl_state_timeout(a))
    log(tag, r['rc'], r['wall_secs'], 's'); save(tag, r)
    m = None
    if r['rc'] == 0:
        try:
            rec = json.load(open(os.path.join(arm, 'afl_arm.json')))
            m = rec['rounds'][-1]['measurement']; save(tag + '_stop_reason', rec.get('stop_reason'))
        except Exception as e:
            m = {'error': str(e)}
    save(tag + '_measure', m)
    return r, m


if 'alt' in stages:
    # Alternation: while DIODE adds directions, AFL++ runs again from the union of
    # everything so far, then DIODE from that AFL corpus; stops when a pass adds nothing, before the LLM.
    # Cycle 1 is the afl / a2d stages above. Ends by building pool_seq (all non-committed seeds, with .calcs).
    max_cycles = int(os.environ.get('ALT_MAX_CYCLES', '5'))
    afl_cov = (status.get('afl_measure') or {}).get('branch_covered')
    d_cov = (status.get('a2d_measure') or {}).get('branch_covered')
    cycles = [{'cycle': 1, 'afl': afl_cov, 'diode': d_cov}]
    seeds_so_far = [P['afl'], os.path.join(ARMS, 'a2d', 'gen')]
    last_afl_pool = P['afl']
    k = 2
    while afl_cov is not None and d_cov is not None and d_cov > afl_cov and k <= max_cycles:
        log('alt cycle', k, 'diode gain', d_cov - afl_cov)
        pool = os.path.join(ARMS, 'pool_seq_c%d' % k)
        n = union_pool(pool, [P['committed']] + seeds_so_far)
        log('alt pool', pool, n, 'seeds')
        arm = os.path.join(ARMS, 'afl_c%d' % k)
        r, m = afl_arm(pool, arm, 'afl_c%d' % k)
        if r['rc'] != 0 or not m or 'branch_covered' not in m:
            cycles.append({'cycle': k, 'afl': None, 'error': 'afl failed'}); break
        prev = d_cov
        afl_cov = m['branch_covered']
        pa = os.path.join(ARMS, 'pool_afl_c%d' % k)
        copy_seeds(os.path.join(arm, 'corpus'), pa)
        log('alt carry calcs', carry_calcs(pa, [pool]))
        save('ingest_afl_c%d' % k, ingest(pa, 'afl_c%d' % k))
        last_afl_pool = pa
        if afl_cov <= prev:
            cycles.append({'cycle': k, 'afl': afl_cov, 'diode': None, 'stop': 'afl added nothing'})
            seeds_so_far = [pa]; break
        darm = os.path.join(ARMS, 'a2d_c%d' % k)
        r = driver(pa, darm, 'a2d_c%d' % k)
        if r['rc'] != 0:
            cycles.append({'cycle': k, 'afl': afl_cov, 'diode': None, 'error': 'driver failed'}); seeds_so_far = [pa]; break
        mr, m = measure(darm, [pa, os.path.join(darm, 'gen')]); save('a2d_c%d_measure' % k, m)
        d_cov = (m or {}).get('branch_covered')
        cycles.append({'cycle': k, 'afl': afl_cov, 'diode': d_cov})
        seeds_so_far = [pa, os.path.join(darm, 'gen')]
        k += 1
    if cycles[-1].get('diode') is not None and cycles[-1].get('afl') is not None and cycles[-1]['diode'] <= cycles[-1]['afl']:
        cycles[-1]['stop'] = 'diode added nothing'
    elif k > max_cycles and 'stop' not in cycles[-1]:
        cycles[-1]['stop'] = 'max cycles'
    save('alt_cycles', cycles)
    n = union_pool(P['seq'], seeds_so_far + [P['afl'], os.path.join(ARMS, 'a2d', 'gen')], exclude_dirs=[P['committed']])
    log('pool_seq', n, 'seeds'); save('pool_seq', {'seeds': n, 'cycles': len(cycles)})
    arm = os.path.join(ARMS, 'alt'); os.makedirs(arm, exist_ok=True)
    mr, m = measure(arm, [P['committed'], P['seq']]); save('alt_measure', m)

if 'llm' in stages:
    arm = os.path.join(ARMS, 'llm')
    r = run([PY, ROOT + '/variant/llm_arm.py', variant, app] + LLM_ARGS,
            os.path.join(ARMS, 'llm.log'), 6 * 3600)
    log('llm', r['rc'], r['wall_secs'], 's'); save('llm', r)
    if os.path.isdir(os.path.join(arm, 'gen')):
        mr, m = measure(os.path.join(arm, 'alone'), [os.path.join(arm, 'gen')]); save('llm_measure', m)

if 'final' in stages:
    if 'llm_measure' not in status and os.path.isdir(os.path.join(ARMS, 'llm', 'gen')):
        mr, m = measure(os.path.join(ARMS, 'llm', 'alone'), [os.path.join(ARMS, 'llm', 'gen')]); save('llm_measure', m)
    arm = os.path.join(ARMS, 'final'); os.makedirs(arm, exist_ok=True)
    # llm/gen exists only when the llm stage ran
    srcs = [P['committed'], P['afl'], os.path.join(ARMS, 'diode', 'gen'), os.path.join(ARMS, 'llm', 'gen')]
    mr, m = measure(arm, [d for d in srcs if os.path.isdir(d)])
    save('final_measure', m)
if 'final_seq' in stages:
    # sequential lineage: committed -> afl -> a2d -> alternation -> llm
    if 'llm_measure' not in status and os.path.isdir(os.path.join(ARMS, 'llm', 'gen')):
        mr, m = measure(os.path.join(ARMS, 'llm', 'alone'), [os.path.join(ARMS, 'llm', 'gen')]); save('llm_measure', m)
    arm = os.path.join(ARMS, 'final_seq'); os.makedirs(arm, exist_ok=True)
    srcs = [P['committed'], P['seq'], os.path.join(ARMS, 'llm', 'gen')] if os.path.isdir(P['seq']) else \
        [P['committed'], P['afl'], os.path.join(ARMS, 'a2d', 'gen'), os.path.join(ARMS, 'llm', 'gen')]
    mr, m = measure(arm, [d for d in srcs if os.path.isdir(d)])
    save('final_seq_measure', m)
log('DONE')
