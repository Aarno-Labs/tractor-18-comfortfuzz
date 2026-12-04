#!/usr/bin/env python3
"""onboard.py <short> [--name RUN] [--from STEP] [--to STEP] [options]

Runs the whole pipeline on a library, one step after the other, and stops at
the first step that fails (appdir.py runs it for `brcov onboard`):

  setup    the sandbox the model works in, and the API inventory
  phase1   the model writes the harness and its tests          (needs a key)
  stage    the harness and tests become the app's build and seed corpus
  phase2   instrumented build, then AFL++ until it stops finding directions
  phase3   the coverage readout: branch directions covered of the library
  phase4   the DIODE stage, the LLM pass on what is left, the final account
           (the LLM pass is skipped without a key)

RUN names the run inside the work area (default "run").  --from and --to take
a step name, to continue a run or to stop early.  With --harness-from DIR the
harness.c and tests/ in DIR are used and phase1 is not run: that is a replay
of a recorded harness, and needs no model.  DIR may also be a library
directory, whose harness/harness.c and corpus/ are then used.
"""
import argparse, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.abspath(os.path.join(HERE, '..', '..')))
from util.paths import WORK_DIR  # noqa: E402
from util import launch  # noqa: E402
STEPS = ('setup', 'phase1', 'stage', 'phase2', 'phase3', 'phase4')


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument('short')
    ap.add_argument('--name', default='run')
    ap.add_argument('--from', dest='first', choices=STEPS, default='setup')
    ap.add_argument('--to', dest='last', choices=STEPS, default='phase4')
    me = os.environ.get('TRACTOR_CMD')
    ap.add_argument('--harness-from', help='directory with harness.c and tests/ to use instead of phase1')
    ap.add_argument('--afl-jobs', type=int, help='AFL++ instances per round (default: half the cores, at most 16)')
    ap.add_argument('--quick', action='store_true', help='check that every step runs: one 30 s AFL++ round on 2 instances, no model in phase4; the readout is not comparable')
    ap.add_argument('--min-free-gb', type=int, default=30, help='refuse to start with less free space in the work area (0: no check)')
    ap.add_argument('--rounds', type=int, help='phase1: model rounds (default 4)')
    ap.add_argument('--model', help='model for phase1 and the LLM pass')
    ap.add_argument('--max-usd-per-round', type=float, help='phase1: spend limit of one model round (default 10)')
    ap.add_argument('--max-usd-per-session', type=float, help='phase4: spend limit of one model session (default 8)')
    ap.add_argument('--force', action='store_true', help='setup: start over in an existing sandbox')
    a = ap.parse_args()
    app = 'tractor-%s_flipper_test' % a.short
    os.makedirs(WORK_DIR, exist_ok=True); free = shutil.disk_usage(WORK_DIR).free >> 30
    if free < a.min_free_gb: sys.exit('onboard: %d GB free in %s, %d wanted (--min-free-gb)' % (free, WORK_DIR, a.min_free_gb))
    sandbox = '%s/arms_param/%s/%s/input_first/sandbox' % (WORK_DIR, a.name, app)
    driver = [sys.executable, os.path.join(HERE, 'driver.py'), a.short, a.name]
    model = ['--model', a.model] if a.model else []
    per_round = ['--max-usd-per-round', str(a.max_usd_per_round)] if a.max_usd_per_round is not None else []
    per_session = ['--max-usd-per-session', str(a.max_usd_per_session)] if a.max_usd_per_session is not None else []
    for step in STEPS[STEPS.index(a.first):STEPS.index(a.last) + 1]:
        cmd = driver + ['variant' if step == 'stage' else step]
        if step == 'setup' and a.force: cmd += ['--force']
        elif step == 'phase1':
            if a.harness_from:
                lib = os.path.isfile(os.path.join(a.harness_from, 'harness', 'harness.c'))
                src, tests = (('harness/harness.c', 'corpus') if lib else ('harness.c', 'tests'))
                shutil.copy(os.path.join(a.harness_from, src), sandbox + '/harness.c')
                shutil.rmtree(sandbox + '/tests'); shutil.copytree(os.path.join(a.harness_from, tests), sandbox + '/tests')
                print('== phase1: harness and tests taken from', a.harness_from, flush=True); continue
            cmd += model + per_round + (['--rounds', str(a.rounds)] if a.rounds else [])
        elif step == 'stage' and a.harness_from: cmd += ['--force']
        elif step == 'phase2':
            if a.quick: cmd += ['--afl-round-secs', '30', '--afl-max-rounds', '1']
            jobs = a.afl_jobs or (2 if a.quick else None)
            if jobs: cmd += ['--afl-jobs', str(jobs)]
        elif step == 'phase4':
            cmd = [sys.executable, os.path.join(HERE, 'phase4.py'), a.short, a.name, 'diode'] + ([] if a.quick else ['llm']) + ['report'] + model + per_session
        print('== %s' % step if me else '== %s: %s' % (step, ' '.join(cmd)), flush=True)
        rc = launch.run(cmd, cwd=os.getcwd()).rc
        if rc: sys.exit('%s: %s failed (exit %d); fix and continue with %s--from %s' % (me or 'onboard', step, rc, me + ' ' if me else '', step))


if __name__ == '__main__':
    main()
