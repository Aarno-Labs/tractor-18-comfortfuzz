#!/usr/bin/env python
"""Run the AFL++ arm of the coverage experiment on one app.

    run_afl_arm_on.py <app_info> -s <committed corpus> [--afl-seed 1]

Builds the app's archive source with afl-clang-fast (instance `afl/`, built
only to be fuzzed -- it never produces a number), then runs the preregistered
round protocol: fixed-random-seed afl-fuzz in 10-minute rounds, stopping when
a round adds < 2pp branch coverage AND < 10 new branch directions, at most 3
rounds.  After every round the queue is snapshotted (for coverage-over-time
curves), staged content-addressed into the arm's cumulative pool, and the
pool is replayed through the `default/` (DFSan+llvm-cov) build -- the only
binary any number comes from.

Artifacts land under --arm-dir (default $COMFORT_FUZZ_WORK/arms/<app>/afl/s<seed>):

    corpus/            the arm's corpus: content-addressed union of the
                       committed seeds and every round's queue
    afl_out/           afl-fuzz working directory (queue lives here)
    rounds/round<k>/   queue/crashes/hangs snapshot, fuzzer_stats, afl.log
    replay/            isolated profraw/profdata cache for this arm
    afl_arm.json       structured per-arm record (protocol, rounds, curves
                       input, stop reason, inventory hash, timings)
    FAILED             written (with a reason) if any state fails

Run under the experiment environment, e.g.:
    APP_HOME=$COMFORT_FUZZ_WORK/hybrid/apps COMFORT_RUNNER=dfsan \\
        comfort-env/bin/python experiments/coverage_driver/run_afl_arm_on.py \\
        tractor_binn2_flipper_test_info -s <corpus> --afl-seed 1
"""
import argparse
import datetime
import importlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time

from typing import Dict, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

import ac2_logging                                                         # noqa: E402

from comfortutils.testapp import get_test_app                              # noqa: E402
from comfortutils.testapp.buildable import (                               # noqa: E402
    BuildableAppInstance, BuildableTestApp,
)
from util.app_info import app_info as app_info_mod                        # noqa: E402
from util.paths import ARMS_ROOT, LLVM_COV
from util.app_info.app_info_util import (                                  # noqa: E402
    AppInfo, get_app_info, parse_app_info_args,
)
from util.app_info.env_vars_util import get_env_vars                       # noqa: E402
from util.coverage_runner import CoverageRunner                            # noqa: E402
from util.runner_util import cmd_lst_from_info                             # noqa: E402
from util.utils import get_file_format                                     # noqa: E402

from experiments.coverage_driver import afl_arm                            # noqa: E402
from experiments.coverage_driver import afl_dict                           # noqa: E402


def _pin_kv(kv: str):
    name, sep, value = kv.partition('=')
    if not (sep and name and value):
        raise argparse.ArgumentTypeError("--pin wants NAME=SHA, got %r" % kv)
    return name, value


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('app', help="app_info module name, e.g. tractor_binn2_flipper_test_info")
    p.add_argument('--pin', action='append', type=_pin_kv, default=[],
                   metavar='NAME=SHA',
                   help="repository revision pin(s) stamped into afl_arm.json "
                        "(provenance; the plan requires the pinned SHAs in "
                        "every result file). Repeatable.")
    p.add_argument('-s', '--seed', required=True,
                   type=lambda s: os.path.expandvars(s),
                   help="Committed seed corpus directory (the shared arm start).")
    p.add_argument('-L', '--loglevel', default='INFO', type=str.upper)
    p.add_argument('--app-args', type=parse_app_info_args, default={})

    a = p.add_argument_group('arm')
    a.add_argument('--afl-seed', type=int, default=1, metavar='N',
                   help="afl-fuzz -s random seed (default 1; the protocol runs "
                        "seeds 1,2,3).")
    a.add_argument('--arm-dir', default=None,
                   help="Output directory (default: "
                        "<arms-root>/<app>/afl/s<afl-seed>).")
    a.add_argument('--arms-root', default=ARMS_ROOT,
                   help="Root for default --arm-dir (default %(default)s; "
                        "outside the instance trees on purpose -- prepare.py -F "
                        "nukes those).")

    r = p.add_argument_group('round protocol (preregistered; change only with '
                             'a protocol amendment)')
    r.add_argument('--round-secs', type=int, default=600)
    r.add_argument('--dict', default=os.environ.get('AFL_ARM_DICT') or 'bitcode',
                   help="afl-fuzz dictionary (-x). 'bitcode' (default, or $AFL_ARM_DICT): the "
                        "string literals of the measurement instance's bitcode, written to "
                        "<arm>/afl.dict (see afl_dict.py); 'none': no dictionary; anything "
                        "else: a dictionary file to use as it is.")
    r.add_argument('--jobs', type=int,
                   default=int(os.environ.get('AFL_ARM_JOBS') or 1),
                   help="afl-fuzz instances per round (default $AFL_ARM_JOBS or "
                        "1). > 1: one main (-M default) plus jobs-1 secondaries "
                        "(-S sNN, random seed afl-seed+N) sharing afl_out; the "
                        "round snapshot is the union of every instance's "
                        "queue/crashes/hangs. Not the preregistered protocol.")
    r.add_argument('--max-rounds', type=int, default=3,
                   help="Round cap (default 3); 0 = no cap (use --max-wall-secs).")
    r.add_argument('--stop-pp', type=float, default=2.0,
                   help="Continue only if a round adds >= this many percentage "
                        "points of branch coverage (default 2.0)...")
    r.add_argument('--stop-directions', type=int, default=10,
                   help="...or >= this many new branch directions (default 10).")
    r.add_argument('--stop-window', type=int, default=1,
                   help="Saturation extension (2026-11-04): when > 1, stop when the "
                        "last N rounds together add fewer than "
                        "max(--stop-directions, --stop-fraction * inventory) "
                        "directions (scoped inventory when --scope-regex is set). "
                        "Default 1 = the preregistered single-round rule.")
    r.add_argument('--stop-fraction', type=float, default=0.0,
                   help="Fraction of the inventory for the window rule (e.g. 0.002).")
    r.add_argument('--max-wall-secs', type=int, default=0,
                   help="Cap on total fuzzing wall time; 0 = none.")

    b = p.add_argument_group('builds')
    b.add_argument('--afl-instance', default='afl',
                   help="Instance name for the afl-clang-fast build (default 'afl').")
    b.add_argument('--measure-instance', default='default',
                   help="Instance whose binary produces every number (default "
                        "'default'; must already exist as a DFSan+llvm-cov build).")
    b.add_argument('--rebuild-afl', action='store_true',
                   help="Rebuild the afl instance even if its executable exists.")
    b.add_argument('--afl-cc', default='afl-clang-fast')
    b.add_argument('--afl-cxx', default='afl-clang-fast++')
    b.add_argument('--afl-fuzz', default='afl-fuzz')
    b.add_argument('--exec-timeout-ms', type=str, default=None,   # a string so '1000+' can be given: afl-fuzz then skips a queue entry that times out instead of aborting (lodepng v2r round 3, 2026-11-13)
                   help="afl-fuzz -t per-exec timeout (default: afl's auto).")
    b.add_argument('--llvm-cov', default=LLVM_COV)

    m = p.add_argument_group('measurement')
    m.add_argument('--overwrite', action='store_true',
                   help="Delete an existing arm directory and start fresh. "
                        "Without this a non-empty arm directory is refused: "
                        "rerunning on top of a previous run's corpus, AFL "
                        "output and replay profiles contaminates the baseline.")
    m.add_argument('--ignore-source-regex', default=None, metavar='REGEX',
                   help="llvm-cov -ignore-filename-regex for every measurement "
                        "and the inventory hash (coverage scope). Defaults to "
                        "the app module's COVERAGE_IGNORE_SOURCE_REGEX; pass '' "
                        "to force whole-binary scope. The scope is recorded in "
                        "afl_arm.json -- numbers are comparable iff binary AND "
                        "scope match.")
    m.add_argument('--scope-regex', default=None, metavar='REGEX',
                   help="Also report, in every measurement, the branch totals "
                        "of the files matching REGEX (the study scope).")
    return p.parse_args()


def fail(arm_dir: str, logger: logging.Logger, msg: str) -> int:
    """Leave the FAILED marker (§3b.8) and report the state as failed."""
    logger.error("%s", msg)
    try:
        os.makedirs(arm_dir, exist_ok=True)
        with open(os.path.join(arm_dir, 'FAILED'), 'w') as f:
            f.write(msg + "\n")
    except OSError:
        logger.exception("could not write FAILED marker in %s", arm_dir)
    return 1


def _nm_count(executable: str, needle: str) -> int:
    proc = subprocess.run(['nm', executable], capture_output=True, text=True,
                          check=False)
    return sum(1 for line in proc.stdout.splitlines()
               if needle.lower() in line.lower())


def ensure_afl_instance(test_app: BuildableTestApp, inst_id: str, cc: str,
                        cxx: str, rebuild: bool,
                        logger: logging.Logger) -> Optional[BuildableAppInstance]:
    """Archive-source build of the app with afl-clang-fast.

    Reuses the make machinery with COMFORT_RUNNER=none, overriding CC/CXX in
    the environment (Makefile.none only sets them when they are make
    defaults).  The whole archive -- library included -- gets AFL
    instrumentation, which is where the branches worth fuzzing live.
    """
    built = BuildableAppInstance.instance_built(test_app, inst_id)
    inst: BuildableAppInstance = test_app.get_instance(inst_id, runner='none')
    if built and not rebuild:
        logger.info("Reusing afl instance at %s", inst.inst_dir)
    else:
        logger.info("Building afl instance at %s (CC=%s)", inst.inst_dir, cc)
        saved = {k: os.environ.get(k) for k in ('CC', 'CXX')}
        os.environ['CC'] = cc
        os.environ['CXX'] = cxx
        try:
            if built and rebuild:
                inst.clean()
            if inst.build(quiet=False) != 0:
                return None
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    n = _nm_count(inst.executable, '__afl')
    if n == 0:
        logger.error("Build gate failed: no __afl symbols in %s -- not an "
                     "AFL-instrumented binary", inst.executable)
        return None
    logger.info("afl build gate: %d __afl symbol(s) in %s", n, inst.executable)
    return inst


def get_measure_instance(test_app: BuildableTestApp, inst_id: str,
                         logger: logging.Logger) -> Optional[BuildableAppInstance]:
    """The default/ build every number comes from, with the §3b.7 gates."""
    if not BuildableAppInstance.instance_built(test_app, inst_id):
        logger.error("No built '%s' instance -- build it first: "
                     "COMFORT_RUNNER=dfsan DFSAN_COVERAGE=1 OPT=-O0 "
                     "python experiments/initial/prepare.py <app> -F", inst_id)
        return None
    inst: BuildableAppInstance = test_app.get_instance(inst_id, runner='dfsan')
    dfsan = _nm_count(inst.executable, 'dfsan')
    prf = _nm_count(inst.executable, '__llvm_prf')
    if dfsan == 0 or prf == 0:
        logger.error("Build gate failed on %s: dfsan symbols=%d, __llvm_prf "
                     "symbols=%d (need both > 0 -- is this a DFSAN_COVERAGE=1 "
                     "build?)", inst.executable, dfsan, prf)
        return None
    logger.info("measure build gate: %d dfsan / %d __llvm_prf symbols in %s",
                dfsan, prf, inst.executable)
    return inst


def afl_target_cmd(info: AppInfo, inst: BuildableAppInstance,
                   anchor_seed: str, logger: logging.Logger) -> List[str]:
    """The afl-fuzz target command: the app's own invocation with @@ as input.

    An app whose params carry no input placeholder reads stdin, which is
    afl-fuzz's default when no @@ appears -- so the TypeError fallback is the
    correct stdin mode, not an error.
    """
    bound = app_info_mod.add_standard_analysis(info, anchor_seed, inst=inst)
    try:
        return cmd_lst_from_info(bound, '@@')
    except TypeError:
        logger.info("app_params has no input placeholder; afl-fuzz will feed stdin")
        return cmd_lst_from_info(bound, None)


def afl_version(afl_fuzz: str) -> str:
    proc = subprocess.run([afl_fuzz], capture_output=True, text=True, check=False)
    first = (proc.stdout or proc.stderr).strip().splitlines()
    if not first:
        return 'unknown'
    return re.sub(r'\x1b\[[0-9;]*m', '', first[0])


def run_afl_round(args: argparse.Namespace, round_dir: str, pool_dir: str,
                  out_dir: str, target_cmd: List[str], env: Dict[str, str],
                  first: bool, logger: logging.Logger) -> Optional[float]:
    """One afl-fuzz round; returns wall seconds, or None on failure."""
    os.makedirs(round_dir, exist_ok=True)
    cmd = [args.afl_fuzz,
           '-i', pool_dir if first else '-',
           '-o', out_dir,
           '-V', str(args.round_secs)]
    if args.exec_timeout_ms is not None:
        cmd += ['-t', str(args.exec_timeout_ms)]
    if getattr(args, 'dict_file', None):
        cmd += ['-x', args.dict_file]
    if os.environ.get('AFL_ARM_MEM_MB', '512') not in ('0', 'none'):   # per-process memory limit for the target, default 512 MB (2026-11-12: hiredis inputs allocated GBs and the container was OOM-killed); AFL_ARM_MEM_MB=0 turns it off
        cmd += ['-m', os.environ.get('AFL_ARM_MEM_MB', '512')]
    base, tail = cmd, ['--'] + target_cmd
    cmd = base + ['-s', str(args.afl_seed)] + (['-M', 'default'] if args.jobs > 1 else []) + tail
    secondaries = [('s%02d' % i, base + ['-s', str(args.afl_seed + i), '-S', 's%02d' % i] + tail)
                   for i in range(1, args.jobs)]

    log_path = os.path.join(round_dir, 'afl.log')
    logger.info("afl-fuzz round (%ds): %s  [log: %s]",
                args.round_secs, ' '.join(cmd), log_path)
    start = time.monotonic()
    with open(log_path, 'w') as log:
        log.write("+ %s\n" % ' '.join(cmd))
        log.flush()
        procs = []
        for name, scmd in secondaries:   # each binds its own free core; the short stagger avoids the binding race
            slog = open(os.path.join(round_dir, 'afl.%s.log' % name), 'w')
            procs.append((name, subprocess.Popen(scmd, stdout=slog, stderr=subprocess.STDOUT,
                                                 env=env, cwd=round_dir), slog))
            time.sleep(0.3)
        try:
            proc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT,
                                  env=env, cwd=round_dir,
                                  timeout=args.round_secs + 600, check=False)
        except subprocess.TimeoutExpired:
            logger.error("afl-fuzz exceeded its round budget by 10 minutes -- "
                         "killed. See %s", log_path)
            for _, sp, slog in procs:
                sp.kill(); sp.wait(); slog.close()
            return None
        dead = []
        for name, sp, slog in procs:   # same -V budget, started a moment later
            try:
                rc = sp.wait(timeout=120)
            except subprocess.TimeoutExpired:
                sp.kill(); rc = sp.wait()
            slog.close()
            if rc != 0:
                dead.append('%s rc=%s' % (name, rc))
        if dead:   # a secondary that failed costs executions, not correctness: the main's result stands
            logger.warning("afl-fuzz secondaries that did not exit 0: %s", ', '.join(dead))
    wall = time.monotonic() - start
    if proc.returncode != 0:
        logger.error("afl-fuzz exited %d. Log tail:", proc.returncode)
        with open(log_path, 'r') as f:
            for line in f.read().splitlines()[-15:]:
                logger.error("  %s", line)
        return None
    return wall


def snapshot_round(out_dir: str, round_dir: str,
                   logger: logging.Logger) -> Dict[str, int]:
    counts = {}
    for sub in ('queue', 'crashes', 'hangs'):
        counts[sub] = afl_arm.snapshot_dir(
            os.path.join(out_dir, 'default', sub), os.path.join(round_dir, sub))
        for inst in sorted(os.listdir(out_dir)):   # --jobs > 1: the secondaries' own finds (names get ,inst:<name>)
            src = os.path.join(out_dir, inst, sub)
            if inst == 'default' or not os.path.isdir(src):
                continue
            os.makedirs(os.path.join(round_dir, sub), exist_ok=True)
            for name in sorted(os.listdir(src)):
                if name.startswith('id:') and ',sync:' not in name and os.path.isfile(os.path.join(src, name)):
                    shutil.copyfile(os.path.join(src, name),
                                    os.path.join(round_dir, sub, '%s,inst:%s' % (name, inst)))
                    counts[sub] += 1
    for name in ('fuzzer_stats', 'plot_data'):
        src = os.path.join(out_dir, 'default', name)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(round_dir, name))
    logger.info("snapshot: %d queue / %d crash / %d hang file(s)",
                counts['queue'], counts['crashes'], counts['hangs'])
    return counts


def _resolve_ignore_regex(app_module: str,
                          cli_override: Optional[str]) -> Optional[str]:
    """The measurement's coverage scope (see --ignore-source-regex).

    Mirrors run_coverage_on.py: CLI wins; otherwise the app module's
    COVERAGE_IGNORE_SOURCE_REGEX (the declared harness-exclusion filter);
    an explicit '' means whole-binary scope.
    """
    if cli_override is not None:
        return cli_override or None
    try:
        mod = importlib.import_module("util.app_info.%s" % app_module)
        return getattr(mod, 'COVERAGE_IGNORE_SOURCE_REGEX', None)
    except ImportError:
        return None


def main(args: argparse.Namespace, logger: logging.Logger) -> int:
    info = get_app_info(args.app, args.app_args, logger)
    if not isinstance(info, AppInfo):
        logger.error("The AFL arm supports plain AppInfo apps only (got %s); "
                     "servers/devices need their own fuzz integration",
                     type(info).__name__)
        return 1
    arm_dir = args.arm_dir
    if arm_dir is None:
        arm_dir = os.path.join(args.arms_root, info.app_name, 'afl',
                               's%d' % args.afl_seed)

    # A used arm directory is refused, not reused: the previous run's corpus
    # pool, AFL queue and cached replay profiles would leak into this run's
    # baseline and rounds, and afl-fuzz refuses a populated -o anyway.
    if os.path.isdir(arm_dir) and os.listdir(arm_dir):
        if not args.overwrite:
            return fail(arm_dir, logger,
                        "arm directory %s is not empty -- a rerun on top of "
                        "previous state contaminates the baseline. Remove it "
                        "or pass --overwrite to start fresh." % arm_dir)
        logger.info("--overwrite: removing existing arm directory %s", arm_dir)
        shutil.rmtree(arm_dir)

    protocol = afl_arm.Protocol(round_secs=args.round_secs,
                                max_rounds=args.max_rounds,
                                stop_pp=args.stop_pp,
                                stop_directions=args.stop_directions,
                                stop_window=getattr(args, 'stop_window', 1),
                                stop_fraction=getattr(args, 'stop_fraction', 0.0),
                                max_wall_secs=getattr(args, 'max_wall_secs', 0))
    # The FAILED guarantee (§3b.8) must survive unexpected exceptions too --
    # a crash without the marker would read as "still running" or worse,
    # "fine" to an orchestrator that only checks for FAILED.
    try:
        return run_arm(args, info, arm_dir, protocol, logger)
    except Exception as exc:
        logger.exception("AFL arm failed with an unexpected exception")
        return fail(arm_dir, logger,
                    "unexpected exception: %s: %s" % (type(exc).__name__, exc))


def run_arm(args: argparse.Namespace, info: AppInfo, arm_dir: str,
            protocol: afl_arm.Protocol, logger: logging.Logger) -> int:
    if not os.path.isdir(args.seed):
        return fail(arm_dir, logger, "seed corpus is not a directory: %s" % args.seed)
    committed = sorted(os.path.join(args.seed, f) for f in os.listdir(args.seed)
                       if os.path.isfile(os.path.join(args.seed, f))
                       and not f.endswith('.calcs'))
    if not committed:
        return fail(arm_dir, logger, "no seed files in %s" % args.seed)
    ext = get_file_format(committed[0])

    test_app = get_test_app(info)
    if not isinstance(test_app, BuildableTestApp):
        return fail(arm_dir, logger,
                    "the AFL arm needs a locally buildable app (got %s)"
                    % type(test_app).__name__)
    measure_inst = get_measure_instance(test_app, args.measure_instance, logger)
    if measure_inst is None:
        return fail(arm_dir, logger, "measurement instance gate failed")
    afl_inst = ensure_afl_instance(test_app, args.afl_instance, args.afl_cc,
                                   args.afl_cxx, args.rebuild_afl, logger)
    if afl_inst is None:
        return fail(arm_dir, logger, "afl instance build failed")

    pool_dir = os.path.join(arm_dir, 'corpus')
    out_dir = os.path.join(arm_dir, 'afl_out')
    replay_dir = os.path.join(arm_dir, 'replay')
    os.makedirs(arm_dir, exist_ok=True)

    staged = afl_arm.stage_files(committed, pool_dir, ext)
    logger.info("Staged committed corpus: %d file(s) -> %d in pool (%d dup)",
                len(committed), staged.total, staged.duplicates)

    ignore_regex = _resolve_ignore_regex(args.app, args.ignore_source_regex)
    logger.info("coverage scope: %s",
                ("excluding sources matching %r" % ignore_regex)
                if ignore_regex else "whole binary")

    runner = CoverageRunner(info, measure_inst, analysis_dir=replay_dir)
    measure_exe = measure_inst.executable

    def measure_pool() -> Optional[afl_arm.Measurement]:
        pool = afl_arm.list_pool(pool_dir)
        runner.run_all(pool)
        # A measurement is valid only when every pool input has a profile:
        # merging whatever exists undercounts coverage and can fake
        # saturation by making a round's delta look small.
        missing = runner.missing_profiles(pool)
        if missing:
            logger.error(
                "replay incomplete: %d of %d pool input(s) produced no "
                "profile (e.g. %s) -- refusing the partial measurement",
                len(missing), len(pool),
                ', '.join(os.path.basename(f) for f in missing[:5]))
            return None
        profdata = runner.merge_profiles(pool)
        if profdata is None:
            return None
        return afl_arm.measure(measure_exe, profdata, args.llvm_cov,
                               ignore_regex=ignore_regex,
                               scope_regex=args.scope_regex or None)

    target_cmd = afl_target_cmd(info, afl_inst, committed[0], logger)
    env = {**os.environ}
    for env_key, env_val in get_env_vars(app_info_mod.add_standard_analysis(
            info, committed[0], inst=afl_inst)).items():
        env[env_key] = env_val
    env['AFL_NO_UI'] = '1'
    env['AFL_SKIP_CPUFREQ'] = '1'

    # The dictionary: keywords AFL++ cannot guess a byte at a time (command and chunk names).
    args.dict_file = None
    dict_tokens = None
    if args.dict == 'bitcode':
        path = os.path.join(arm_dir, 'afl.dict')
        llvm_dis = os.path.join(os.path.dirname(args.llvm_cov), 'llvm-dis')
        dict_tokens = afl_dict.build(os.path.join(measure_inst.inst_dir, 'bytecode'), llvm_dis, path)
        if dict_tokens:
            args.dict_file = path
            logger.info("afl dictionary: %d token(s) from the bitcode string literals -> %s",
                        dict_tokens, path)
        else:
            logger.warning("afl dictionary: no bitcode string literals found (%s); fuzzing without one",
                           os.path.join(measure_inst.inst_dir, 'bytecode'))
    elif args.dict != 'none':
        if not os.path.isfile(args.dict):
            return fail(arm_dir, logger, "dictionary file not found: %s" % args.dict)
        args.dict_file = os.path.abspath(args.dict)

    record: Dict = {
        'app': args.app,
        'app_name': info.app_name,
        'dictionary': {'source': args.dict, 'file': args.dict_file, 'tokens': dict_tokens},
        'pins': dict(args.pin),
        'arm': 'afl',
        'afl_seed': args.afl_seed,
        'afl_version': afl_version(args.afl_fuzz),
        'target_cmd': target_cmd,
        'protocol': dict(protocol._asdict()),
        'coverage_scope': {'ignore_regex': ignore_regex,
                           'scope_regex': args.scope_regex or None},
        'instances': {
            'afl': {'dir': afl_inst.inst_dir, 'executable': afl_inst.executable,
                    'sha256': afl_arm.sha256_file(afl_inst.executable)},
            'measure': {'dir': measure_inst.inst_dir,
                        'executable': measure_inst.executable,
                        'sha256': afl_arm.sha256_file(measure_inst.executable)},
        },
        'corpus': {'committed_dir': os.path.abspath(args.seed),
                   'committed_files': len(committed),
                   'committed_manifest': sorted(afl_arm.sha256_file(f)
                                                for f in committed),
                   'pool_dir': pool_dir, 'ext': ext},
        'started': datetime.datetime.now().isoformat(timespec='seconds'),
        'rounds': [],
        'stop_reason': None,
        'jobs': args.jobs,
    }

    def write_record() -> None:
        with open(os.path.join(arm_dir, 'afl_arm.json'), 'w') as f:
            json.dump(record, f, indent=1)

    logger.info("Baseline replay of the committed corpus through %s",
                args.measure_instance)
    t0 = time.monotonic()
    baseline = measure_pool()
    if baseline is None:
        write_record()
        return fail(arm_dir, logger, "baseline replay failed (incomplete "
                    "replay or profile merge -- see log)")
    record['inventory_hash'] = baseline.inventory_hash
    record['rounds'].append({'round': 0, 'kind': 'baseline',
                             'wall_secs': round(time.monotonic() - t0, 1),
                             'pool_files': staged.total,
                             'measurement': baseline.as_dict()})
    write_record()
    logger.info("Baseline: %d/%d branch direction(s), %.2f%%",
                baseline.branch_covered, baseline.branch_count,
                baseline.branch_percent)

    prev = baseline
    history = [baseline]
    fuzz_total = 0.0
    stop_reason = 'max_rounds'
    k = 0
    while True:
        k += 1
        round_dir = os.path.join(arm_dir, 'rounds', 'round%d' % k)
        t0 = time.monotonic()
        wall_fuzz = run_afl_round(args, round_dir, pool_dir, out_dir,
                                  target_cmd, env, first=(k == 1),
                                  logger=logger)
        if wall_fuzz is None:
            write_record()
            return fail(arm_dir, logger, "afl-fuzz failed in round %d" % k)
        counts = snapshot_round(out_dir, round_dir, logger)
        queue_files = afl_arm.list_pool(os.path.join(round_dir, 'queue'))
        staged_round = afl_arm.stage_files(queue_files, pool_dir, ext)
        cur = measure_pool()
        if cur is None:
            write_record()
            return fail(arm_dir, logger, "replay failed after round %d "
                        "(incomplete replay or profile merge -- see log)" % k)
        if cur.inventory_hash != baseline.inventory_hash:
            write_record()
            return fail(arm_dir, logger,
                        "inventory hash changed mid-run (round %d): %s -> %s. "
                        "The measurement binary is not the one the baseline "
                        "used; every number in this arm is void."
                        % (k, baseline.inventory_hash, cur.inventory_hash))
        delta_pp = cur.branch_percent - prev.branch_percent
        new_dirs = cur.branch_covered - prev.branch_covered
        record['rounds'].append({
            'round': k, 'kind': 'fuzz',
            'wall_secs': round(time.monotonic() - t0, 1),
            'fuzz_secs': round(wall_fuzz, 1),
            'snapshot': counts,
            'staged_new': staged_round.new,
            'pool_files': staged_round.total,
            'measurement': cur.as_dict(),
            'delta_pp': round(delta_pp, 4),
            'new_directions': new_dirs,
            'fuzzer_stats': afl_arm.read_fuzzer_stats(out_dir),
        })
        write_record()
        logger.info("Round %d: +%d staged, %d/%d directions (%.2f%%), "
                    "delta %.2fpp / %d new direction(s)",
                    k, staged_round.new, cur.branch_covered, cur.branch_count,
                    cur.branch_percent, delta_pp, new_dirs)
        history.append(cur)
        fuzz_total += wall_fuzz
        reason = afl_arm.stop_reason(history, protocol, fuzz_total)
        prev = cur
        if reason:
            stop_reason = reason
            break

    record['stop_reason'] = stop_reason
    record['finished'] = datetime.datetime.now().isoformat(timespec='seconds')
    write_record()

    print()
    print("=" * 72)
    print("AFL arm: %s (afl-fuzz -s %d)" % (info.app_name, args.afl_seed))
    print("=" * 72)
    print("  stop reason     : %s" % stop_reason)
    print("  arm corpus      : %s (%d file(s))"
          % (pool_dir, record['rounds'][-1]['pool_files']))
    print("  inventory hash  : %s" % record['inventory_hash'])
    print()
    print("  round  pool  covered/total   branch%   delta_pp  new_dirs")
    for r in record['rounds']:
        m = r['measurement']
        print("  %5d  %4d  %7d/%-7d  %6.2f%%  %8s  %8s"
              % (r['round'], r['pool_files'], m['branch_covered'],
                 m['branch_count'], m['branch_percent'],
                 ('%+.2f' % r['delta_pp']) if 'delta_pp' in r else '--',
                 r.get('new_directions', '--')))
    print()
    print("  Reminder: these numbers come from replaying the corpus through "
          "the %s build;" % args.measure_instance)
    print("  the afl binary produced none of them. Record: %s"
          % os.path.join(arm_dir, 'afl_arm.json'))
    return 0


if __name__ == '__main__':
    cmd_args = parse_args()
    log_name = "%s-%s" % (os.path.basename(sys.argv[0]), cmd_args.app)
    log = ac2_logging.logger(log_name, loglevel=cmd_args.loglevel)
    log.debug("called as: %s", sys.argv)
    try:
        sys.exit(main(cmd_args, log))
    except Exception:
        log.exception("%s failed", sys.argv[0])
        sys.exit(1)
