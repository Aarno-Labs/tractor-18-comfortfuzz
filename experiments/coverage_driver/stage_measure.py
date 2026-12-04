#!/usr/bin/env python
"""Stage seeds into an arm pool and replay it through default/ -- one step.

    stage_measure.py <app_info> --arm-dir <arms/<app>/<arm>> \\
        [--src-dir DIR ...] [--file F ...] --json-out measure.json

The orchestrator runs every arm replay through this command, under its
RSS/log shim, rather than in-process: each state's recorded peak RSS then
covers the replays too, a hung replay is killed with its process group, and
the replay's own output lands in the state log.

Staging is content-addressed (afl_arm.stage_files), the replay directory
persists per arm so successive measurements of a growing pool stay
incremental, and a pool input that produces no profile refuses the whole
measurement -- merging whatever exists undercounts coverage and can fake
saturation.
"""
import argparse
import json
import logging
import os
import sys

from typing import List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

import ac2_logging                                                         # noqa: E402

from comfortutils.testapp import get_test_app                              # noqa: E402
from comfortutils.testapp.buildable import BuildableTestApp                # noqa: E402
from util.app_info.app_info_util import AppInfo, get_app_info              # noqa: E402
from util.coverage_runner import CoverageRunner                            # noqa: E402
from util.utils import get_file_format                                     # noqa: E402
from util.paths import LLVM_COV

from experiments.coverage_driver import afl_arm                            # noqa: E402
from experiments.coverage_driver.run_afl_arm_on import get_measure_instance  # noqa: E402


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('app', help="app_info module name")
    p.add_argument('--arm-dir', required=True,
                   help="arm directory; the pool is <arm-dir>/corpus and the "
                        "isolated replay cache <arm-dir>/replay")
    p.add_argument('--src-dir', action='append', default=[],
                   help="stage every non-.calcs file in this directory "
                        "(repeatable)")
    p.add_argument('--file', action='append', default=[],
                   help="stage this one file (repeatable)")
    p.add_argument('--ext', default=None,
                   help="staged-name extension (default: the pool's existing "
                        "extension, else the first staged file's format)")
    p.add_argument('--instance', default='default',
                   help="measurement instance (default 'default'; gated on "
                        "dfsan + __llvm_prf symbols)")
    p.add_argument('--ignore-source-regex', default=None,
                   help="llvm-cov -ignore-filename-regex coverage scope")
    p.add_argument('--scope-regex', default=None,
                   help="also report the branch totals of the files matching "
                        "this regex (the study scope), next to the whole "
                        "measurement")
    p.add_argument('--llvm-cov', default=LLVM_COV)
    p.add_argument('--json-out', required=True,
                   help="where the measurement JSON goes")
    p.add_argument('-L', '--loglevel', default='INFO', type=str.upper)
    return p.parse_args(argv)


def main(args: argparse.Namespace, logger: logging.Logger) -> int:
    info = get_app_info(args.app, {}, logger)
    if not isinstance(info, AppInfo):
        logger.error("stage_measure supports plain AppInfo apps only (got %s)",
                     type(info).__name__)
        return 1
    test_app = get_test_app(info)
    if not isinstance(test_app, BuildableTestApp):
        logger.error("needs a locally buildable app (got %s)",
                     type(test_app).__name__)
        return 1
    inst = get_measure_instance(test_app, args.instance, logger)
    if inst is None:
        return 1

    src_files: List[str] = []
    for d in args.src_dir:
        if not os.path.isdir(d):
            logger.error("no such source directory: %s", d)
            return 1
        src_files += [os.path.join(d, f) for f in sorted(os.listdir(d))
                      if os.path.isfile(os.path.join(d, f))
                      and not f.endswith('.calcs')]
    for f in args.file:
        if not os.path.isfile(f):
            logger.error("no such file to stage: %s", f)
            return 1
        src_files.append(f)

    pool = os.path.join(args.arm_dir, 'corpus')
    ext = args.ext
    if ext is None:
        existing = afl_arm.list_pool(pool) if os.path.isdir(pool) else []
        if existing:
            ext = os.path.basename(existing[0]).rsplit('.', 1)[-1]
        elif src_files:
            ext = get_file_format(src_files[0])
        else:
            logger.error("empty pool and nothing to stage -- nothing to "
                         "measure")
            return 1
    staged = afl_arm.stage_files(src_files, pool, ext)
    pool_files = afl_arm.list_pool(pool)
    if not pool_files:
        logger.error("pool %s is empty after staging", pool)
        return 1
    logger.info("staged %d file(s) (%d new, %d dup); pool now %d",
                len(src_files), staged.new, staged.duplicates, len(pool_files))

    runner = CoverageRunner(info, inst,
                            analysis_dir=os.path.join(args.arm_dir, 'replay'))
    runner.run_all(pool_files)
    missing = runner.missing_profiles(pool_files)
    if missing:
        logger.error("replay incomplete: %d of %d pool input(s) produced no "
                     "profile (e.g. %s) -- refusing the partial measurement",
                     len(missing), len(pool_files),
                     ', '.join(os.path.basename(f) for f in missing[:5]))
        return 3
    profdata = runner.merge_profiles(pool_files)
    if profdata is None:
        logger.error("profile merge failed")
        return 3
    m = afl_arm.measure(inst.executable, profdata, args.llvm_cov,
                        ignore_regex=args.ignore_source_regex or None,
                        scope_regex=args.scope_regex or None)
    payload = {'measurement': m.as_dict(),
               'pool': pool,
               'pool_files': len(pool_files),
               'staged_new': staged.new,
               'ext': ext,
               'profdata': profdata}
    with open(args.json_out, 'w') as f:
        json.dump(payload, f, indent=1)
    print("stage_measure: %d/%d branch direction(s), %.2f%% (pool %d file(s))"
          % (m.branch_covered, m.branch_count, m.branch_percent,
             len(pool_files)))
    if m.scoped:
        print("stage_measure: scoped %d/%d, %.2f%% over %d file(s) matching %r"
              % (m.scoped['branch_covered'], m.scoped['branch_count'],
                 m.scoped['branch_percent'], m.scoped['files'],
                 m.scoped['regex']))
    return 0


if __name__ == '__main__':
    cmd_args = parse_args()
    log = ac2_logging.logger('stage_measure-%s' % cmd_args.app,
                             loglevel=cmd_args.loglevel)
    try:
        sys.exit(main(cmd_args, log))
    except Exception:
        log.exception("stage_measure failed")
        sys.exit(1)
