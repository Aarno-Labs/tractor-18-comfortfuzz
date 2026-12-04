#!/usr/bin/env python3
"""Phase-1 sandbox for the input-first harness.

    make(short, variant, from_variant=None, force=False) -> {if_dir, sandbox, tools, hname, app}
    sandbox.py <short> <variant> [--from-variant V] [--force] [--dir IF_DIR]

The library comes from the app tree ($BENCHMARK_APPS_HOME/hybrid/archives/<app>), or with --from-variant from that
variant's archive in the work area.
Layout under $COMFORT_FUZZ_WORK/arms_param/<variant>/<app>/input_first/ (or --dir):
  sandbox/   what the model sees: src/ (the library, from the archive without its harness), an empty
             harness.c, build.sh, check.sh, an empty tests/
  tools/     outside the sandbox: Makefile, api.json, config.json, if_api_log.h (gen_wrap.py), last_check.json
  pristine/  copies of src/, build.sh, check.sh for the driver's guard
build.sh builds ./harness_cov (llvm-cov instrumented, no ASan: the build coverage is measured with) and ./harness_chk
(ASan, with if_api_log.h included in front of the harness translation unit only; used by check.sh alone).
"""
import argparse, json, os, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.append(os.path.abspath(os.path.join(HERE, '..', '..')))
import inventory, gen_wrap
from util.paths import BENCHMARK_APPS, LLVM_BIN, WORK_DIR
PY = sys.executable

BUILD_SH = """#!/bin/bash
# Builds ./harness_cov (coverage build of harness.c + src/) and ./harness_chk (the same with AddressSanitizer and
# the API-boundary log; only ./check.sh uses it). Run after every edit of harness.c.
cd "$(dirname "$0")"
T=%(tools)s
one() {   # <output> <cflags> <ldflags> <1 = route the public API through the boundary log>
  rm -rf .build && mkdir .build && cp -r src/. .build/ && cp $T/Makefile .build/Makefile
  if [ -n "$4" ]; then { echo "#include \\"$T/if_api_log.h\\""; echo '#line 1 "harness.c"'; cat harness.c; } > .build/%(hname)s
  else cp harness.c .build/%(hname)s; fi
  CC=%(drift)s/clang CXX=%(drift)s/clang++ CFLAGS="$2" CXXFLAGS="$2" LDFLAGS="$3" make -s -C .build %(app)s 2>&1 | grep -v '^make' | tail -60
  [ -x .build/%(app)s ] && cp .build/%(app)s ./$1
}
rm -f harness_cov harness_chk
one harness_cov "-O0 -g -fprofile-instr-generate -fcoverage-mapping" "-fprofile-instr-generate -fcoverage-mapping" "" || { echo "BUILD FAILED"; exit 1; }
one harness_chk "-O0 -g -fsanitize=address -fno-omit-frame-pointer" "-fsanitize=address" 1 || { echo "BUILD FAILED (checked build)"; exit 1; }
rm -rf .build
echo "build OK -> ./harness_cov ./harness_chk"
"""
CHECK_SH = """#!/bin/bash
# Runs every file of tests/ through ./harness_cov and ./harness_chk and reports, per public function and parameter,
# how many distinct values reached the library, and any crash with its top frames.  ./check.sh [--inputs DIR]
cd "$(dirname "$0")"
exec %(py)s %(here)s/check.py --tools %(tools)s --sandbox "$PWD" "$@"
"""


def paths(short, variant, if_dir=None):
    app = inventory.load_cfg(short)['app']
    d = if_dir or '%s/arms_param/%s/%s/input_first' % (WORK_DIR, variant, app)
    return {'if_dir': d, 'sandbox': d + '/sandbox', 'tools': d + '/tools', 'pristine': d + '/pristine', 'app': app}


def make(short, variant, from_variant=None, force=False, if_dir=None):
    P = paths(short, variant, if_dir); app = P['app']
    arch = ('%s/param/%s/archives/%s' % (WORK_DIR, from_variant, app) if from_variant
            else os.path.join(BENCHMARK_APPS, 'hybrid', 'archives', app))
    hname = app + ('.cpp' if os.path.exists(os.path.join(arch, app + '.cpp')) else '.c')
    sb, tools = P['sandbox'], P['tools']
    if os.path.exists(sb):
        if not force: sys.exit('sandbox exists: %s (use --force)' % sb)
        for d in (sb, tools, P['pristine']): shutil.rmtree(d, ignore_errors=True)
    os.makedirs(sb + '/src'); os.makedirs(sb + '/tests'); os.makedirs(tools)
    for f in sorted(os.listdir(arch)):
        p = os.path.join(arch, f)
        if f == hname: continue
        if f == 'Makefile': shutil.copy(p, tools + '/Makefile')
        elif os.path.isdir(p): shutil.copytree(p, sb + '/src/' + f)
        else: shutil.copy(p, sb + '/src/' + f)
    open(sb + '/harness.c', 'w').close()
    api = inventory.build(short, sb + '/src')
    ref = inventory.load_api(short) if os.path.exists(os.path.join(inventory.app_dir(short), 'api.json')) else None
    if ref and ref['counts'] != api['counts']: sys.exit('api.json of %s does not match the sandbox sources: %s vs %s' % (short, ref['counts'], api['counts']))
    json.dump(api, open(tools + '/api.json', 'w'), indent=1)
    open(tools + '/if_api_log.h', 'w').write(gen_wrap.gen(short))
    libfiles = sorted({f for _, _, fs in os.walk(sb + '/src') for f in fs})
    json.dump({'short': short, 'app': app, 'variant': variant, 'hname': hname, 'lib_files': libfiles,
               'annotations': inventory.load_cfg(short).get('annotations', {})}, open(tools + '/config.json', 'w'), indent=1)
    for name, body in (('build.sh', BUILD_SH), ('check.sh', CHECK_SH)):
        open(os.path.join(sb, name), 'w').write(body % {'tools': tools, 'hname': hname, 'drift': LLVM_BIN, 'app': app, 'py': PY, 'here': HERE})
        os.chmod(os.path.join(sb, name), 0o755)
    os.makedirs(P['pristine'])
    shutil.copytree(sb + '/src', P['pristine'] + '/src')
    for name in ('build.sh', 'check.sh'): shutil.copy(os.path.join(sb, name), P['pristine'])
    return {**P, 'hname': hname}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('short'); ap.add_argument('variant')
    ap.add_argument('--from-variant'); ap.add_argument('--force', action='store_true'); ap.add_argument('--dir')
    A = ap.parse_args()
    print(json.dumps(make(A.short, A.variant, A.from_variant, A.force, A.dir), indent=1))
