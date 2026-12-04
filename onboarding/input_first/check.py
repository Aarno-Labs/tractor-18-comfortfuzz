#!/usr/bin/env python3
"""Boundary check for the input-first harness; run as ./check.sh inside the sandbox.

    check.py --tools T --sandbox S [--inputs DIR] [--corpus] [--jobs N]

Runs every input file (default S/tests) through S/harness_chk (ASan + API-boundary log, see gen_wrap.py) twice and,
in tests mode, through S/harness_cov once. Reports per public function whether it was called and per parameter how
many distinct values reached the library; the same per field of every public struct that is passed in.
Hard checks (tests mode), exit status 1 and "ok": false in T/last_check.json when one fails:
  - every public function called;
  - every parameter and every passed-in struct field takes more than one value over the inputs, or is listed in
    S/CONSTANTS as `<function>.<param>: <reason>` / `<struct>.<field>: <reason>` with one of the six reasons;
  - no harness-caused crash: a failed addressability assertion of the wrapper on a buffer or out parameter
    (exit 97), or a crash whose first frame inside the harness or the library is in harness.c. A struct argument
    that is not addressable is reported (tree_warnings) but not failed: the library may have returned it;
  - every input exits 0 in both builds, within the time limit (a library crash on a test file is reported with
    its frames: such a file does not belong in tests/);
  - the two harness_chk runs of an input give the same log (determinism).
--corpus (phase 2): any directory of inputs, one run each, report only: ok is false only for a harness-caused crash.
"""
import argparse, collections, concurrent.futures, json, os, re, resource, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_wrap
REASONS = ('address', 'pass-through', 'fault', 'environment', 'build', 'single-valid-value')
sys.path.append(os.path.abspath(os.path.join(HERE, '..', '..')))
from util.paths import LLVM_BIN  # noqa: E402
from util.machine import jobs as machine_jobs  # noqa: E402
SYMBOLIZER = LLVM_BIN + '/llvm-symbolizer'
RSS_MB = 4096    # per-run memory cap
ASAN = ('exitcode=98:detect_leaks=0:allocator_may_return_null=1:symbolize=1:external_symbolizer_path=%s:handle_abort=1'
        ':hard_rss_limit_mb=%d' % (SYMBOLIZER, RSS_MB))
FRAME = re.compile(r'^\s*#(\d+) 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)(?::\d+)?\s*$')
HARNESS_FILES = ('harness.c', 'if_api_log.h')


def limits(asan=True):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try: resource.setrlimit(resource.RLIMIT_STACK, (256 << 20, 256 << 20))
    except Exception: pass
    if not asan:     # ASan maps terabytes of shadow, so its cap is hard_rss_limit_mb in ASAN_OPTIONS instead
        resource.setrlimit(resource.RLIMIT_AS, (2 * RSS_MB << 20, 2 * RSS_MB << 20))


def run(exe, inp, timeout, log=None):
    env = {'PATH': '/usr/bin:/bin', 'ASAN_OPTIONS': ASAN, 'LLVM_PROFILE_FILE': '/dev/null'}
    if log: env['IF_LOG'] = log
    try:
        p = subprocess.run([exe, inp], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
                           timeout=timeout, preexec_fn=lambda: limits(os.path.basename(exe) != 'harness_cov'), cwd=os.path.dirname(log) if log else '/tmp')
        return p.returncode, p.stderr.decode(errors='replace')
    except subprocess.TimeoutExpired:
        return 'timeout', ''


def attribute(rc, err, lib_files):
    """-> None (clean) or {kind: harness|library|unattributed|exit|timeout, what, frames}."""
    if rc == 0: return None
    if rc == 'timeout': return {'kind': 'timeout', 'what': 'time limit', 'frames': []}
    if rc == 97:
        m = re.search(r'IF_HARNESS_DEFECT (.*)', err)
        return {'kind': 'harness', 'what': 'boundary assertion: ' + (m.group(1) if m else '?'), 'frames': []}
    if 'hard rss limit exhausted' in err:
        return {'kind': 'exit', 'what': 'memory limit: the run used more than %d MB' % RSS_MB, 'frames': []}
    if 'ERROR: AddressSanitizer' in err or 'ERROR: LeakSanitizer' in err:
        what = re.search(r'ERROR: \w+Sanitizer: (.*)', err); what = what.group(1)[:160] if what else 'sanitizer report'
        frames, kind = [], None
        for line in err.splitlines():
            m = FRAME.match(line)
            if not m:
                if frames and not line.strip(): break     # first stack only
                continue
            fn, f, ln = m.group(2), os.path.basename(m.group(3)), m.group(4)
            frames.append('%s %s:%s' % (fn, f, ln))
            if kind is None and f in HARNESS_FILES: kind = 'harness'
            elif kind is None and f in lib_files: kind = 'library'
        return {'kind': kind or 'unattributed', 'what': what, 'frames': frames[:8]}
    if isinstance(rc, int) and rc < 0: return {'kind': 'unattributed', 'what': 'signal %d without a sanitizer report' % -rc, 'frames': []}
    return {'kind': 'exit', 'what': 'exit status %s' % rc, 'frames': []}


def one(args):
    sb, inp, corpus, lib_files, tmp = args
    name = os.path.basename(inp); res = {'input': name, 'problems': [], 'log': None}
    logs = []
    for k in range(1 if corpus else 2):
        lg = os.path.join(tmp, '%s.%d.log' % (name, k))
        rc, err = run(os.path.join(sb, 'harness_chk'), inp, 30, lg)
        logs.append((rc, open(lg, 'rb').read() if os.path.exists(lg) else b''))
        if k == 0:
            a = attribute(rc, err, lib_files)
            if a: res['problems'].append({**a, 'build': 'harness_chk'})
        if os.path.exists(lg): os.remove(lg)
    res['log'] = logs[0][1]
    if not corpus:
        if logs[0] != logs[1]: res['nondeterministic'] = True
        rc, err = run(os.path.join(sb, 'harness_cov'), inp, 10)
        if rc != 0 and not res['problems']:
            res['problems'].append({'kind': 'timeout' if rc == 'timeout' else 'exit', 'build': 'harness_cov', 'frames': [],
                                    'what': 'time limit' if rc == 'timeout' else ('signal %d' % -rc if rc < 0 else 'exit status %d' % rc)})
    return res


def passed_in(api, an):
    """Public structs reachable from a non-out parameter: their fields are parameters."""
    structs = {s['name']: s for s in api['structs']}; seen, todo = [], []
    for f in api['functions']:
        for p in f['params']:
            kind, tgt = gen_wrap.classify(p['desugared'], structs)
            if tgt and p['name'] not in an.get('out', {}).get(f['name'], []): todo.append(tgt)
    while todo:
        s = todo.pop()
        if s in seen: continue
        seen.append(s)
        for fl in structs[s]['fields']:
            kind, tgt = gen_wrap.classify(fl['desugared'], structs)
            if tgt: todo.append(tgt)
            todo += list(an.get('struct_fields', {}).get('%s.%s' % (s, fl['name']), {}).get('cases', {}).values())
    return [s['name'] for s in api['structs'] if s['name'] in seen]


def constants(sb):
    out, bad = {}, []
    p = os.path.join(sb, 'CONSTANTS')
    if os.path.exists(p):
        for line in open(p):
            line = line.split('#')[0].strip()
            if not line: continue
            m = re.match(r'^([\w.]+)\s*:\s*([\w-]+)', line)
            if m and m.group(2) in REASONS: out[m.group(1)] = m.group(2)
            else: bad.append(line)
    return out, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tools', required=True); ap.add_argument('--sandbox', required=True)
    ap.add_argument('--inputs'); ap.add_argument('--corpus', action='store_true'); ap.add_argument('--jobs', type=int, default=machine_jobs(8))
    ap.add_argument('--json-out')
    A = ap.parse_args()
    sb = os.path.abspath(A.sandbox); cfg = json.load(open(A.tools + '/config.json')); api = json.load(open(A.tools + '/api.json'))
    an = cfg.get('annotations', {}); lib_files = set(cfg['lib_files'])
    jout = A.json_out or A.tools + '/last_check.json'
    rep = {'ok': False, 'mode': 'corpus' if A.corpus else 'tests', 'inputs': 0, 'failures': [], 'functions': {}, 'fields': {},
           'harness_defects': [], 'tree_warnings': [], 'library_crashes': [], 'other_problems': [], 'nondeterministic': [], 'constants': {}}

    def finish(msg=None):
        if msg: rep['failures'].append(msg); print('FAIL: ' + msg)
        rep['ok'] = not rep['failures']
        json.dump(rep, open(jout, 'w'), indent=1)
        print('\nRESULT: ' + ('PASS' if rep['ok'] else 'FAIL (%d)' % len(rep['failures'])))
        sys.exit(0 if rep['ok'] else 1)

    for b in ('harness_chk',) + (() if A.corpus else ('harness_cov',)):
        if not os.access(os.path.join(sb, b), os.X_OK): finish('./%s is missing: run ./build.sh first' % b)
    ind = os.path.abspath(A.inputs or os.path.join(sb, 'tests'))
    inputs = sorted(os.path.join(ind, f) for f in os.listdir(ind) if os.path.isfile(os.path.join(ind, f)) and not f.endswith('.calcs')) if os.path.isdir(ind) else []
    rep['inputs'] = len(inputs)
    if not inputs: finish('no input files in %s' % ind)
    tmp = tempfile.mkdtemp(prefix='ifcheck.')
    calls = collections.Counter(); vals = collections.defaultdict(set); fvals = collections.defaultdict(set)
    try:
        with concurrent.futures.ThreadPoolExecutor(A.jobs) as ex:
            for r in ex.map(one, [(sb, i, A.corpus, lib_files, tmp) for i in inputs]):
                for line in (r['log'] or b'').decode(errors='replace').splitlines():
                    t = line.split('\t')
                    if len(t) != 5: continue
                    if t[0] == 'C': calls[t[1]] += 1
                    elif t[0] == 'P': vals[(t[1], t[2])].add((t[3], t[4]))
                    elif t[0] == 'F': fvals[t[1]].add((t[3], t[4]))
                    elif t[0] == 'W':
                        w = {'input': r['input'], 'what': '%s(%s): %s' % (t[1], t[2], t[3])}
                        if w not in rep['tree_warnings']: rep['tree_warnings'].append(w)
                for pr in r['problems']:
                    e = {'input': r['input'], **pr}
                    rep['harness_defects' if pr['kind'] == 'harness' else 'library_crashes' if pr['kind'] == 'library' else 'other_problems'].append(e)
                if r.get('nondeterministic'): rep['nondeterministic'].append(r['input'])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    const, badc = constants(sb); rep['constants'] = const
    known = {'%s.%s' % (f['name'], p['name']) for f in api['functions'] for p in f['params']} | \
            {'%s.%s' % (s['name'], x['name']) for s in api['structs'] for x in s['fields']}
    fails = rep['failures']
    for line in badc: fails.append('CONSTANTS: cannot read "%s" (want `<function>.<param>: <reason>`, reason one of %s)' % (line, ', '.join(REASONS)))
    for k in const:
        if k not in known: fails.append('CONSTANTS: %s is not a public parameter or struct field' % k)

    def status(key, n, called=True):
        if not called: return 'not called'
        if n > 1: return 'ok'
        if key in const: return 'constant (%s)' % const[key]
        return 'ONE VALUE' if n == 1 else 'NO VALUE'

    print('%s: %d input file(s) from %s\n' % (rep['mode'], len(inputs), ind))
    print('%-28s %-16s %8s  %s' % ('function', 'parameter', 'distinct', 'status')); nf = npar = okf = okp = 0
    for f in api['functions']:
        fn = f['name']; c = calls[fn]; nf += 1; okf += c > 0
        if f.get('variadic'): print('%-28s %-16s %8s  %s' % (fn, '', '', 'variadic: not wrapped, read the harness')); continue
        fr = rep['functions'][fn] = {'calls': c, 'params': {}}
        print('%-28s %-16s %8s  %s' % (fn, '(calls)', c, 'ok' if c else 'NOT CALLED'))
        if not c and not A.corpus: fails.append('%s is never called' % fn)
        for p in f['params']:
            key = '%s.%s' % (fn, p['name']); n = len(vals[(fn, p['name'])]); st = status(key, n, c > 0); npar += 1; okp += st == 'ok'
            kinds = sorted({k for k, _ in vals[(fn, p['name'])]})
            sc = [int(v, 16) for k, v in vals[(fn, p['name'])] if k == 'scalar']; bits = 0
            for v in sc: bits |= v
            fr['params'][p['name']] = {'distinct': n, 'status': st, 'kinds': kinds, 'type': p['type'], **({'bits_seen': '%x' % bits, 'max': max(sc)} if sc else {})}
            print('%-28s %-16s %8d  %s%s%s' % ('', p['name'], n, st, '  [%s]' % ','.join(kinds) if kinds else '', '  bits seen %x' % bits if sc else ''))
            if c and st in ('ONE VALUE', 'NO VALUE') and not A.corpus:
                fails.append('%s takes %s over the inputs and has no reason in CONSTANTS' % (key, 'one value' if n == 1 else 'no value'))
    print('\n%-44s %8s  %s' % ('field of a passed-in public struct', 'distinct', 'status')); nfl = okfl = 0
    for sname in passed_in(api, an):
        s = next(x for x in api['structs'] if x['name'] == sname)
        for x in s['fields']:
            key = '%s.%s' % (sname, x['name'])
            if gen_wrap.classify(x['desugared'], {y['name']: y for y in api['structs']})[0] == 'structval' and key not in fvals: continue   # embedded struct: its own fields are listed
            n = len(fvals[key]); st = status(key, n); nfl += 1; okfl += st == 'ok'
            rep['fields'][key] = {'distinct': n, 'status': st}
            print('%-44s %8d  %s' % (key, n, st))
            if st in ('ONE VALUE', 'NO VALUE') and not A.corpus:
                fails.append('%s takes %s over the inputs and has no reason in CONSTANTS' % (key, 'one value' if n == 1 else 'no value'))
    rep['summary'] = {'functions': nf, 'functions_called': okf, 'params': npar, 'params_varied': okp,
                      'params_constant': sum(1 for f in rep['functions'].values() for p in f['params'].values() if p['status'].startswith('constant')),
                      'fields': nfl, 'fields_varied': okfl}
    print('\nfunctions called %d/%d, parameters with more than one value %d/%d (%d constant with a reason), struct fields %d/%d'
          % (okf, nf, okp, npar, rep['summary']['params_constant'], okfl, nfl))

    def show(title, items, n=12):
        if not items: return
        print('\n%s: %d' % (title, len(items)))
        for e in items[:n]:
            print('  %s [%s] %s' % (e['input'], e.get('build', ''), e['what']))
            for fr_ in e.get('frames', [])[:6]: print('      ' + fr_)
        if len(items) > n: print('  ... %d more' % (len(items) - n))
    show('HARNESS-CAUSED CRASHES (fix harness.c)', rep['harness_defects'])
    show('struct arguments that were not addressable before the call (a harness-built tree that breaks memory validity, or a tree the library returned)', rep['tree_warnings'])
    show('library crashes (first frame in the library)', rep['library_crashes'])
    show('other problems (non-zero exit, time limit, unattributed crash)', rep['other_problems'])
    if rep['nondeterministic']: print('\nNOT DETERMINISTIC (two runs, different log): %s' % ', '.join(rep['nondeterministic'][:20]))
    if rep['harness_defects']: fails.append('%d input(s) crash in the harness' % len(rep['harness_defects']))
    if not A.corpus:
        if rep['library_crashes']: fails.append('%d test file(s) crash inside the library: tests/ must hold inputs that exit 0 (note the crash in NOTES.md and remove the file)' % len(rep['library_crashes']))
        if rep['other_problems']: fails.append('%d test file(s) do not exit 0 within the time limit' % len(rep['other_problems']))
        if rep['nondeterministic']: fails.append('%d test file(s) are not deterministic' % len(rep['nondeterministic']))
    if fails:
        print('\nFailed checks:')
        for x in fails: print('  - ' + x)
    finish()


if __name__ == '__main__':
    main()
