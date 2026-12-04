#!/usr/bin/env python
"""Drive a target to every reachable tainted branch, deterministically.

Unlike run_branch_flipper_on.py this has no sink and no bug objective: the only
goal is to take every direction of every branch whose condition is influenced by
the input.  It ends by printing a saturation certificate that states plainly
what was covered, what was proven unsatisfiable, and what remains unknown.
"""
import argparse
import os
import sys

import ac2_logging

from comfortutils.testapp import get_test_app
from util.app_info import app_info
from util.app_info.app_info_util import get_app_info, parse_app_info_args
from util.app_runner import setup_app_runner
from util.runner_util import get_runner
from util.paths import LLVM_COV

from experiments.coverage_driver import certify
from experiments.coverage_driver.driver import DriverConfig, explore


def parse_args():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('app', help="app_info module name, e.g. tractor_binn_flipper_test_info")
    p.add_argument("-L", "--loglevel", default="INFO", type=str.upper)
    p.add_argument('--app-args', type=parse_app_info_args, default={})

    p.add_argument('-s', '--seed', default=None,
                   type=lambda s: os.path.expandvars(s),
                   help="Seed file or directory. Omit to bootstrap from a synthetic "
                        "input -- the loop does not require a corpus.")
    p.add_argument('--instance', default=None, metavar='ID',
                   help="Build instance (directory under the app dir) to drive. Defaults "
                        "to the standard dfsan build. Use this to compare builds that "
                        "differ in what DFSan can see: an -O0 build keeps switch "
                        "instructions that -O2 folds away, and does not report a callee's "
                        "switch at its inlined call site.")
    p.add_argument('-o', '--out-dir', default=None,
                   help="Where generated inputs go (default: <analysis>/coverage_corpus). "
                        "A relative path is resolved against the analysis directory, "
                        "not the current directory.")

    g = p.add_argument_group('search')
    g.add_argument('--max-rounds', type=int, default=None,
                   help="Stop after N rounds (default: run to coverage saturation).")
    g.add_argument('--max-attempts', type=int, default=None,
                   help="Stop after N total flip attempts.")
    g.add_argument('--round-attempts', type=int, default=None, metavar='N',
                   help="At most N flip attempts per round (default: unbounded). Seeds the "
                        "round did not get to carry over behind the next round's new "
                        "inputs, so flip solutions and re-seeds are attempted from before "
                        "the initial corpus is exhausted; without it a 26-seed corpus ate "
                        "a 220-attempt cap in round 1.")
    g.add_argument('--attempt-jobs', type=int, default=1, metavar='N',
                   help="Global queue: run up to N attempts at once (needs --attempt-timeout).")
    g.add_argument('--first-pass-once', action='store_true',
                   help="Global queue: the first pass tries every target once, from one seed, with "
                        "one solve and one run (no repair); when the queue is empty the attempts "
                        "set aside go back in with --unsat-defer as the limit and repair on.")
    g.add_argument('--deep-once', action='store_true',
                   help="Global queue: a target a seed reaches only beyond --max-prefix gets one "
                        "try (one solve, one run) from the seed that reaches it most shallowly, "
                        "after the targets within the limit and only if none of them attempted it.")
    g.add_argument('--unsat-defer-retry', action='store_true',
                   help="Global queue: when the queue runs dry, put the attempts --unsat-defer "
                        "skipped back in with the limit doubled, until none is left.")
    g.add_argument('--unsat-defer', type=int, default=3, metavar='N',
                   help="Within a round, once a site direction has come back UNSAT from "
                        "N seeds, defer further attempts on it until every other "
                        "direction had its turn (default: 3; 0 disables). Attempts are "
                        "planned seed-major, so one check every seed reaches with the "
                        "same unsatisfiable formula otherwise eats the budget: libgit2 "
                        "packfile spent 95 of 200 attempts on indexer.c:657.")
    g.add_argument('--max-instances-per-site', type=int, default=1, metavar='N',
                   help="How many dynamic occurrences of the same branch to try before "
                        "giving up on it (default: 1). Occurrences are tried shallowest "
                        "prefix first; a later loop iteration can be satisfiable when an "
                        "earlier one is not. The default was 3, but until the attempt "
                        "dedup key included the trace index those extra instances were "
                        "silently discarded -- so 3 behaved as 1. Measured on binn, "
                        "honouring 3 costs more than it wins: at a 400-attempt budget it "
                        "took solves from 21 down to 10, because escalation eats the "
                        "budget breadth would have used. Raise it when depth is what you "
                        "need, e.g. with --presume-first.")
    g.add_argument('--site-identity', choices=('linecol', 'id'), default='linecol',
                   help="Branch-site identity. 'linecol' (default) merges every "
                        "condition sharing a source position -- a macro body's "
                        "conditions all sit on the invocation line. 'id' keys on "
                        "the DFSan instruction id so each condition is targeted.")
    g.add_argument('--harvest-divergent', action='store_true',
                   help="Keep solver-produced inputs whose rerun covered a new "
                        "in-scope direction even when the flip failed or diverged.")
    g.add_argument('--top-down', action='store_true',
                   help="Attempt each seed's targets shallowest-first (by trace "
                        "index) instead of breadth-first over occurrence rank.")
    g.add_argument('--no-repair', action='store_true',
                   help="One solve, one run per attempt: never repair a divergence; "
                        "a rerun that covered a new in-scope direction is kept as "
                        "a seed (implies --harvest-divergent).")
    g.add_argument('--global-top-down', action='store_true',
                   help="One queue over the whole pool, shallowest target first; "
                        "produced inputs are planned and queued at once. With "
                        "--no-repair this is generational search.")
    g.add_argument('--carry-pins', action='store_true',
                   help="Carry the prefix pins the divergence repair found on "
                        "earlier attempts of a seed into its later attempts; "
                        "an unsat with carried pins is retried bare.")
    g.add_argument('--max-prefix', type=int, default=None, metavar='N',
                   help="Skip targets whose path prefix exceeds N constraints. Guards "
                        "against solver blow-up deep inside loops. Skipped targets are "
                        "counted and reported, never silently dropped.")
    g.add_argument('--ignore-site-regex', default=None, metavar='REGEX',
                   help="Never attempt sites whose 'source path:line' matches REGEX (the "
                        "measurement's ignore scope, e.g. hash backends whose formulas "
                        "run through the hash).")
    g.add_argument('--include-site-regex', default=None, metavar='REGEX',
                   help="Attempt only sites whose source path matches REGEX (applied "
                        "after --ignore-site-regex). Narrows the solver budget to the "
                        "code under study, e.g. '/src/libgit2/(transports/|indexer\\.c)'.")
    g.add_argument('--target-file', default=None, metavar='JSON',
                   help="Attempt only the (DFSan instruction id, direction) pairs in "
                        "JSON ({\"targets\": [[inst, direction], ...]}; needs "
                        "--site-identity id). Only seeds reaching a target are planned "
                        "and a rerun is harvested exactly when it takes a target.")
    g.add_argument('--stop-repair-regex', default=None, metavar='REGEX',
                   help="Divergence repair gives up at sites whose source path "
                        "matches REGEX (default: the --ignore-site-regex). Pass '' "
                        "to repair anywhere. Keep this to sites whose formula is "
                        "not worth enforcing (hash cores); the harness's own "
                        "length guards are cheap repairs and must stay in.")
    g.add_argument('--attempt-timeout', type=int, default=None, metavar='SECS',
                   help="Wall-clock ceiling per flip attempt (default: none). The z3 "
                        "timeout bounds only check(); formula construction and the "
                        "divergence-repair recursion do not stop on it -- seen on "
                        "libgit2 as 21-minute 'solves' under a 5 s z3 timeout and a "
                        "pass that hung for 4 h. An attempt over the ceiling is "
                        "recorded TIMEOUT and the pass continues.")
    g.add_argument('--run-retries', type=int, default=3, metavar='N',
                   help="Retry a failed instrumented run N times before recording an "
                        "error (default 3). DFSan aborts when personality() is refused, "
                        "which on some hosts is intermittent; without this the flakiness "
                        "would be mistaken for a solver verdict.")
    g.add_argument('--solver-timeout', type=int, default=10000, metavar='MS',
                   help="Z3 timeout per solve (default 10000; 0 disables).")

    b = p.add_argument_group('bootstrap (used only when --seed is omitted)')
    b.add_argument('--bootstrap-start', type=int, default=4, metavar='N',
                   help="First synthetic input size in bytes (default 4).")
    b.add_argument('--bootstrap-cap', type=int, default=4096, metavar='N',
                   help="Largest synthetic input to try before giving up (default 4096).")
    b.add_argument('--extend-by', default='1,2,4,8,16,64',
                   help="Byte counts to append to promising inputs when a round stalls "
                        "(default 1,2,4,8,16,64). A byte past EOF is never tainted, so it "
                        "never yields a constraint -- extension is the only way new file "
                        "offsets enter the search. Pass '' to disable.")
    b.add_argument('--extend-top', type=int, default=8, metavar='N',
                   help="Extend the N inputs carrying the most tainted sites (default 8).")
    b.add_argument('--bootstrap-fill', default='ramp',
                   choices=['ramp', 'zero', 'ones', 'ascii'],
                   help="Byte pattern. 'ramp' (0x00,0x01,...) keeps distinct offsets "
                        "distinguishable to the solver (default).")

    r = p.add_argument_group('presumed taint')
    r.add_argument('--presume', default='', metavar='RULES',
                   help="Comma-separated presumption rules used to PRIORITISE targets: "
                        "R1 (arm of an observed-tainted switch), R2 (shares a value with "
                        "an observed-tainted check in the same function), R3 (inside a "
                        "function called with a tainted argument). Needs --cov-source, and "
                        "--cov-binary/--cov-profdata for llvm-cov's branch inventory. "
                        "Off by default. Presumption never strengthens the certificate; "
                        "it only reorders what the loop spends its budget on.")

    r2 = p.add_argument_group('presumed taint (escalation)')
    r2.add_argument('--presume-escalate', type=int, default=None, metavar='N',
                    help="Try up to N dynamic instances of a target that carries an unlock "
                         "score, instead of --max-instances-per-site. Spends the extra "
                         "budget on branches that open presumed-tainted code.")

    r2.add_argument('--presume-first', action='store_true',
                    help="Attempt scored targets (including their deeper loop instances) "
                         "before any unscored target. Without this the rank-major order "
                         "spends the whole budget at rank 0 and --presume-escalate never "
                         "gets used.")

    r2.add_argument('--retarget-carried', action='store_true',
                    help="Carried-site retargeting for the implicit-flow carries. When a "
                         "target whose expression is ite(cond, const, other) comes back "
                         "unsat, force a flip of the prefix branch whose expression is "
                         "cond from the same seed, even if that direction is covered "
                         "elsewhere, so the carried site can be re-planned from the "
                         "result. Also skips re-proving (site, direction, expression) "
                         "triples already proven unsat.")
    r2.add_argument('--byte-signatures', action='store_true',
                    help="Within a seed, treat (site, direction, input bytes the condition "
                         "reads) as the unit of coverage for scheduling: also attempt a "
                         "direction that is covered elsewhere at an occurrence over bytes "
                         "this seed never took it on (a number parser's digit-class test on "
                         "the one character that blocks a later target). The coverage claim "
                         "stays per site.")
    r2.add_argument('--max-signatures-per-site', type=int, default=2, metavar='N',
                    help="With --byte-signatures: at most N distinct byte sets per "
                         "(site, direction) per seed, shallowest first (default 2).")
    r2.add_argument('--forward-repair', type=int, default=32, metavar='N',
                    help="Forward-repair depth (default 32, 0 disables). A rerun that "
                         "diverged at a constraint reading only bytes the solver just set "
                         "continues from the mutated input instead of pinning the "
                         "divergence back: byte-at-a-time compares against a constant "
                         "(prefixcmp, strcmp loops) then solve one byte per step.")
    r2.add_argument('--relax-pins', action='store_true',
                    help="When solving for a branch/arm, drop prefix constraints over the "
                         "same symbolic value. Without this, any branch whose value was "
                         "already tested upstream is unsat by construction.")

    c = p.add_argument_group('certificate')
    c.add_argument('--cov-binary', default=None,
                   help="Coverage-instrumented binary. Enables the saturation certificate.")
    c.add_argument('--cov-profdata', default=None,
                   help="Merged .profdata covering the final corpus.")
    c.add_argument('--cov-ignore-regex', default=None, metavar='REGEX',
                   help="llvm-cov -ignore-filename-regex for the inventory hash. Must be "
                        "the regex the arm measurements use, or the hash cannot pin "
                        "them; it also keeps the export small (unfiltered libgit2: "
                        "~27 GB).")
    c.add_argument('--cov-source', default=None,
                   help="Source file to certify, e.g. .../build/<app>/binn.c")
    c.add_argument('--llvm-cov', default=LLVM_COV)
    c.add_argument('--report-json', default=None, metavar='PATH',
                   help="Write the run report (rounds, stats, stop reason, and "
                        "each round's produced-seed names) as JSON. The "
                        "orchestrator reads it to apply the preregistered "
                        "second-seeded-pass rule (last round ADDED >= 5 new "
                        "branch directions) and to measure llvm coverage at "
                        "every driver-round boundary for the §3a curve.")
    c.add_argument('--save-outcomes', default=None, metavar='PATH',
                   help="Write this run's per-target solver outcomes as JSON. "
                        "A later passive certification of the corpus "
                        "(python -m experiments.coverage_driver.certify "
                        "--outcomes PATH) can then restore the "
                        "UNSAT/TIMEOUT/DIVERGED classes it cannot reconstruct "
                        "from .calcs alone.")
    c.add_argument('--strict-observed-taint', action='store_true',
                   help="Classify only on an exact (line,col) match with a DFSan "
                        "record. By default a 'case' label inherits the taint of the "
                        "switch that dispatches to it, because llvm-cov positions the "
                        "label and DFSan positions the statement, so the two never "
                        "join. On binn.c that default moves 107 sites out of "
                        "REACHED_TAINT_UNKNOWN, where they were being reported with "
                        "no taint evidence despite sitting under a tainted switch.")

    k = p.add_argument_group('source construct completion (experimental)')
    k.add_argument('--constructs', action='store_true',
                   help="Also report source construct completion: the fraction of "
                        "the C constructs' semantic obligations the corpus resolved, "
                        "keyed on the Clang AST rather than on (line, col). Needs "
                        "--cov-binary, --cov-profdata and --construct-build-dir. Kept "
                        "behind a flag during the migration -- certify.py and llvm-cov "
                        "stay available side by side, and the two numbers are not "
                        "comparable: they have different denominators and this one "
                        "counts obligations, not branches.")
    k.add_argument('--construct-build-dir', default=None,
                   help="Directory holding the coverage build's translation units.")
    k.add_argument('--construct-source', action='append', default=None,
                   help="Translation unit to include (repeatable; default: every .c "
                        "in the build dir).")
    k.add_argument('--construct-cflags', default='-I.',
                   help="Flags for the AST dump; must match how the TU was compiled.")
    k.add_argument('--construct-calcs-dir', default=None,
                   help="Directory of .calcs for the taint channel (default: the "
                        "driver's own analysis corpus).")
    k.add_argument('--construct-same-execution', action='store_true',
                   help="The reach and taint channels came from one process (a "
                        "covdfsan build). Without this, no decision can be reported "
                        "ONLY_UNTAINTED -- absence of a taint record in one binary is "
                        "not evidence about what another one reached.")
    k.add_argument('--construct-json-out', default=None)
    args = p.parse_args()
    if args.first_pass_once and not args.unsat_defer:
        p.error('--first-pass-once needs --unsat-defer >= 1')
    if args.deep_once and args.max_prefix is None:
        p.error('--deep-once needs --max-prefix')
    return args


def resolve_seeds(resolved, logger):
    if resolved is None:
        return []
    if os.path.isfile(resolved):
        return [resolved]
    if os.path.isdir(resolved):
        # Smallest first: when a trace pass runs against a time cap, the
        # order decides how many seeds get traced at all.
        seeds = sorted((os.path.join(resolved, f) for f in os.listdir(resolved)
                        if os.path.isfile(os.path.join(resolved, f))
                        and not f.endswith('.calcs')),
                       key=lambda p: (os.path.getsize(p), p))
        if not seeds:
            logger.error("No seed files in %s", resolved)
        return seeds
    logger.error("Seed path %s is neither a file nor a directory", resolved)
    return []


# Last line of a run that completed; its absence means the driver died.
END_MARKER = "[driver: end stop_reason=%s]"


def write_report(path, app, result, finished):
    """The run report; written after every round, then once more at the end."""
    import json as json_mod
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json_mod.dump({'app': app,
                       'finished': finished,
                       'stop_reason': result.stop_reason,
                       'seeds_generated': result.seeds_generated,
                       'corpus_dir': result.corpus_dir,
                       'run_errors': result.run_errors,
                       'stats': result.coverage.stats(),
                       'rounds': [dict(r._asdict()) for r in result.rounds]},
                      f, indent=1)
    os.replace(tmp, path)


def main(args, logger):
    info = get_app_info(args.app, args.app_args, logger)
    setup_app_runner(info)

    # add_standard_analysis needs *some* path to anchor the analysis directory,
    # even when we intend to bootstrap without a corpus.
    anchor = args.seed if args.seed else '.'
    inst = None
    if args.instance:
        app = get_test_app(info)
        if not app.has_instance(args.instance):
            logger.error("No such build instance: %s (looked in %s)",
                         args.instance, app.app_dir)
            return 1
        inst = app.get_instance(args.instance, runner='dfsan')
        logger.info("driving build instance %s", args.instance)
    info = app_info.add_standard_analysis(info, anchor, inst=inst)
    seeds = resolve_seeds(info.seed_file if args.seed else None, logger)
    if args.seed and not seeds:
        return 1

    analysis_dir = os.path.dirname(info.seed_file)
    # A relative --out-dir is resolved against the analysis directory, not the
    # CWD. Downstream staging resolves generated inputs relative to analysis, so
    # a CWD-relative out-dir gets written in one place and looked for in another
    # ("File to stage <analysis>/<out-dir>/0000.bin doesn't exist"), and litters
    # whatever directory you happened to run from. This matches the default,
    # which is analysis-relative.
    if args.out_dir:
        out_dir = (args.out_dir if os.path.isabs(args.out_dir)
                   else os.path.join(analysis_dir, args.out_dir))
    else:
        out_dir = os.path.join(analysis_dir, 'coverage_corpus')

    runner = get_runner(info, sink_types=())

    cfg = DriverConfig(
        max_rounds=args.max_rounds,
        max_attempts=args.max_attempts,
        max_instances_per_site=args.max_instances_per_site,
        unsat_defer=args.unsat_defer or None,
        unsat_defer_retry=args.unsat_defer_retry,
        first_pass_once=args.first_pass_once,
        deep_once=args.deep_once,
        attempt_jobs=args.attempt_jobs,
        round_attempts=args.round_attempts,
        max_prefix=args.max_prefix,
        ignore_site_regex=args.ignore_site_regex or None,
        include_site_regex=args.include_site_regex or None,
        target_file=args.target_file or None,
        stop_repair_regex=args.stop_repair_regex,
        attempt_timeout=args.attempt_timeout or None,
        solver_timeout=args.solver_timeout or None,
        run_retries=args.run_retries,
        run_timeout=getattr(info, 'hard_timeout', None),
        bootstrap_start=args.bootstrap_start,
        bootstrap_cap=args.bootstrap_cap,
        bootstrap_fill=args.bootstrap_fill,
        extend_by=tuple(int(x) for x in args.extend_by.split(',') if x.strip()),
        extend_top=args.extend_top,
        presume_escalate=args.presume_escalate,
        presume_first=args.presume_first,
        relax_pins=args.relax_pins,
        forward_repair=args.forward_repair,
        retarget_carried=args.retarget_carried,
        byte_signatures=args.byte_signatures,
        max_signatures_per_site=args.max_signatures_per_site,
        presume_rules=tuple(x.strip().upper() for x in args.presume.split(',') if x.strip()),
        presume_source=args.cov_source,
        cov_binary=args.cov_binary,
        cov_profdata=args.cov_profdata,
        llvm_cov=args.llvm_cov,
        site_identity=args.site_identity,
        harvest_divergent=args.harvest_divergent,
        top_down=args.top_down,
        carry_pins=args.carry_pins,
        no_repair=args.no_repair,
        global_top_down=args.global_top_down,
    )

    progress = None
    if args.report_json:
        progress = lambda r: write_report(args.report_json, args.app, r, False)
    result = explore(info, runner, seeds, out_dir, cfg, logger, progress=progress)

    stats = result.coverage.stats()
    print()
    print("=" * 72)
    print("Coverage-driven exploration: %s" % args.app)
    print("=" * 72)
    print("  stop reason        : %s" % result.stop_reason)
    print("  rounds             : %d" % len(result.rounds))
    print("  inputs generated   : %d  (%s)" % (result.seeds_generated, result.corpus_dir))
    if result.run_errors:
        print("  instrumented-run errors retried : %d  (flaky DFSan startup, not solver verdicts)"
              % result.run_errors)
    print("  tainted sites seen : %d" % stats['sites'])
    print("  directions covered : %d / %d  (%d missing)"
          % (stats['directions_covered'], stats['directions_total'],
             stats['directions_missing']))
    print("  loop sites (>=10 dynamic instances) : %d" % stats['loop_sites'])
    if result.rounds:
        print()
        print("  round  extended  attempts  solved  unsat  diverged  timeout  from-seeds  from-flips  new-seeds")
        for r in result.rounds:
            print("  %5d  %8d  %8d  %6d  %5d  %8d  %7d  %10d  %10d  %9d"
                  % (r.number, r.extended, r.attempts, r.solved, r.unsat, r.diverged,
                     r.timeout, r.ingest_directions, r.flip_directions, r.new_seeds))

    if args.report_json:
        write_report(args.report_json, args.app, result, True)
        print("  run report         : %s" % args.report_json)

    if args.save_outcomes:
        # Bind the outcomes to their origin: the dfsan binary that was
        # explored, the full corpus the exploration saw (initial seeds plus
        # everything generated), the budget, and -- when the certificate
        # inputs were given -- the measurement binary's inventory hash.
        # certify refuses to apply an outcomes file whose binding does not
        # match the corpus/binary being certified.
        from experiments.coverage_driver import afl_arm
        corpus_files = list(seeds)
        if os.path.isdir(result.corpus_dir):
            corpus_files += [os.path.join(result.corpus_dir, f)
                             for f in os.listdir(result.corpus_dir)
                             if os.path.isfile(os.path.join(result.corpus_dir, f))
                             and not f.endswith('.calcs')]
        inv = None
        if args.cov_binary and args.cov_profdata:
            try:
                inv = afl_arm.inventory_hash(afl_arm.run_export(
                    args.cov_binary, args.cov_profdata, args.llvm_cov,
                    ignore_regex=args.cov_ignore_regex or None))
            except Exception:
                logger.exception("could not compute inventory hash; outcomes "
                                 "will be unpinned")
        meta = certify.outcomes_meta(
            app=args.app, executable=info.app_path,
            config=dict(cfg._asdict()), corpus_files=corpus_files,
            inventory_hash=inv)
        meta.update({'corpus_dir': result.corpus_dir,
                     'stop_reason': result.stop_reason,
                     'rounds': len(result.rounds)})
        saved = certify.save_outcomes(result.coverage, args.save_outcomes, meta)
        print()
        print("  solver outcomes    : %d target(s) -> %s  (%s)"
              % (saved, args.save_outcomes,
                 'inventory-pinned' if inv else 'UNPINNED: no --cov-binary'))

    if args.cov_binary and args.cov_profdata and args.cov_source:
        print()
        cert = certify.build(result.coverage, args.cov_binary, args.cov_profdata,
                             args.cov_source, args.llvm_cov,
                             inherit_switch_taint=not args.strict_observed_taint)
        print(cert.summary())
    else:
        print()
        print("  (no certificate: pass --cov-binary, --cov-profdata and --cov-source")
        print("   to cross-reference against llvm-cov's branch inventory)")

    if args.constructs:
        print()
        _print_construct_completion(args, info, logger)

    print(END_MARKER % result.stop_reason, flush=True)
    return 0


def _print_construct_completion(args, info, logger):
    """Source construct completion, alongside the site-keyed certificate.

    Deliberately additive during the migration.  The two reports answer
    different questions and have different denominators, so they are printed
    side by side rather than one replacing the other, and no attempt is made to
    reconcile the percentages.
    """
    try:
        from experiments.coverage_driver import construct_coverage as cc
        from experiments.coverage_driver import construct_report as creport
        from experiments.coverage_driver import run_construct_coverage as ccli
    except ImportError:
        print("  (no construct report: its modules are not installed)")
        return

    if not (args.cov_binary and args.cov_profdata and args.construct_build_dir):
        print("  (no construct report: needs --cov-binary, --cov-profdata and "
              "--construct-build-dir)")
        return
    calcs_dir = args.construct_calcs_dir or info.get_local_analysis_folder()
    argv = ['--build-dir', args.construct_build_dir,
            '--binary', args.cov_binary,
            '--profdata', args.cov_profdata,
            '--calcs-dir', calcs_dir,
            '--cflags=' + args.construct_cflags]
    for src in (args.construct_source or ()):
        argv += ['--source', src]
    if args.cov_source:
        argv += ['--path-filter', os.path.basename(args.cov_source)]
    if args.construct_same_execution:
        argv.append('--same-execution')
    if args.construct_json_out:
        argv += ['--json-out', args.construct_json_out]
    try:
        ccli.main(argv)
    except Exception:
        logger.exception("construct completion report failed")


if __name__ == "__main__":
    cmd_args = parse_args()
    log_name = "%s-%s" % (os.path.basename(sys.argv[0]), cmd_args.app)
    log = ac2_logging.logger(log_name, loglevel=cmd_args.loglevel)
    log.debug("called as: %s", sys.argv)
    try:
        sys.exit(main(cmd_args, log))
    except Exception:
        log.exception("%s failed", sys.argv[0])
        sys.exit(1)
