"""Coverage runner - runs apps with LLVM source-based coverage instrumentation
and collects line/function/branch coverage reports.

Typical workflow:
    runner = CoverageRunner(app_info, coverage_inst)
    runner.run_all(seed_files)
    profdata = runner.merge_profiles()
    print(runner.get_report(profdata))
"""
from __future__ import annotations

import glob
import json
import os
import subprocess

from typing import List, Optional, TYPE_CHECKING

import ac2_logging

import signal

from util.app_info.app_info import add_standard_analysis
from util.app_info.app_info_util import AppInfo, ServerInfo
from util.app_info.env_vars_util import get_env_vars
from util.runner_util import cmd_lst_from_info, client_cmd_from_info, do_popen, _no_core_dumps

if TYPE_CHECKING:
    from comfortutils.testapp.buildable import BuildableAppInstance


PROFRAW_SUFFIX = '.profraw'
TIMED_OUT_SUFFIX = '.timedout'   # beside an empty .profraw: the seed timed out when run alone
PROFDATA_FILENAME = 'merged.profdata'

# The filename used by PersistentServerCoverageRunner for the live profraw.
# Distinct from the per-seed basename-derived names produced by run_one()
# so the two schemes can coexist in the same analysis directory.
PERSISTENT_PROFRAW_FILENAME = 'persistent_server.profraw'
PERSISTENT_PROFDATA_FILENAME = 'persistent_server.profdata'


def aggregate_by_dir(report: str) -> str:
    """Re-format a per-file llvm-cov report aggregated by parent directory.

    Each file row (e.g. build/libpng-v1.6.46/png.c) is collapsed into its
    parent directory (e.g. build/libpng-v1.6.46), with counts summed and
    cover percentages recomputed.  The separator and TOTAL lines are
    preserved verbatim from the original.
    """
    from collections import OrderedDict

    header_line = ''
    separator_line = ''
    total_line = ''
    data_rows: List[str] = []

    in_data = False
    for line in report.splitlines():
        if 'Filename' in line and 'Regions' in line:
            header_line = line
            in_data = True
            continue
        if not in_data:
            continue
        if line.lstrip().startswith('---'):
            separator_line = line
            continue
        if line.lstrip().startswith('TOTAL'):
            total_line = line
            continue
        if line.strip():
            data_rows.append(line.strip())

    # Parse each data row into (dirname, r_tot, r_mis, f_tot, f_mis,
    #                                      l_tot, l_mis, b_tot, b_mis).
    # llvm-cov report columns (whitespace-split, filenames have no spaces):
    #   0:filename  1:r_tot  2:r_mis  3:r_pct%  4:f_tot  5:f_mis  6:f_pct%
    #   7:l_tot  8:l_mis  9:l_pct%  10:b_tot  11:b_mis  12:b_pct%
    dir_stats: 'OrderedDict[str, List[int]]' = OrderedDict()
    for row in data_rows:
        parts = row.split()
        if len(parts) < 13:
            continue
        dir_name = os.path.dirname(parts[0]) or parts[0]
        try:
            vals = [int(parts[1]), int(parts[2]),
                    int(parts[4]), int(parts[5]),
                    int(parts[7]), int(parts[8]),
                    int(parts[10]), int(parts[11])]
        except (ValueError, IndexError):
            continue
        if dir_name not in dir_stats:
            dir_stats[dir_name] = [0] * 8
        for i, v in enumerate(vals):
            dir_stats[dir_name][i] += v

    def pct(total: int, missed: int) -> str:
        if total == 0:
            return '-'
        return '%.2f%%' % (100.0 * (total - missed) / total)

    # Build output table.  Replace "Filename" with "Directory" in the header
    # and adjust the name-column width to fit the longest directory name.
    name_w = max((len(d) for d in dir_stats), default=8)
    name_w = max(name_w, len('Directory'))

    new_header = header_line.replace('Filename', 'Directory', 1)
    # Pad or trim the name column to match the new width.
    old_name_w = header_line.index('Regions') - 1  # approximate
    pad_diff = name_w - old_name_w
    if pad_diff > 0:
        new_header = 'Directory' + ' ' * (name_w - len('Directory')) + new_header[header_line.index('Regions') - 1:]
    else:
        new_header = 'Directory' + ' ' * (name_w - len('Directory')) + new_header[header_line.index('Regions') - 1:]

    out = [new_header]
    for dir_name, s in dir_stats.items():
        r_tot, r_mis, f_tot, f_mis, l_tot, l_mis, b_tot, b_mis = s
        out.append('%-*s  %8d  %14d  %9s  %10d  %16d  %9s  %9d  %12d  %9s  %10d  %15d  %9s' % (
            name_w, dir_name,
            r_tot, r_mis, pct(r_tot, r_mis),
            f_tot, f_mis, pct(f_tot, f_mis),
            l_tot, l_mis, pct(l_tot, l_mis),
            b_tot, b_mis, pct(b_tot, b_mis),
        ))

    if separator_line:
        out.append(separator_line)
    if total_line:
        out.append(total_line)
    return '\n'.join(out) + '\n'


def _drop_empty_file_sections(report: str) -> str:
    """Remove file sections that contain no function rows.

    llvm-cov --show-functions emits a section for every source file referenced
    by the coverage data, including headers that have no instrumented functions.
    Those sections add noise; this helper strips them out.
    """
    # Split into per-file blocks on the "File '...'" marker.
    import re
    blocks = re.split(r'(?=^File )', report, flags=re.MULTILINE)
    kept = []
    for block in blocks:
        if not block.startswith('File '):
            # Preamble (empty or pre-file content) — keep as-is.
            kept.append(block)
            continue
        lines = block.splitlines()
        # A section has function rows if there are lines beyond the header (File,
        # column header, separator) and the TOTAL line that are not blank.
        data_lines = [
            l for l in lines[3:]          # skip File / column-header / separator
            if l.strip() and not l.lstrip().startswith('TOTAL')
            and not l.lstrip().startswith('---')
        ]
        if data_lines:
            kept.append(block)
    return ''.join(kept)


class CoverageRunner:
    """Runs a coverage-instrumented app on seed files and collects LLVM coverage data.

    The runner stores per-seed .profraw files and a merged .profdata file in
    the coverage instance's analysis/ directory.
    """

    def __init__(self, app_info: AppInfo, inst: 'BuildableAppInstance',
                 ignore_source_regex: Optional[str] = None,
                 analysis_dir: Optional[str] = None) -> None:
        """*analysis_dir* overrides where profraw/profdata files are cached.

        The default (the instance's own analysis/) is a shared cache keyed by
        seed basename, so two callers replaying same-named, different-content
        seeds through it silently reuse each other's profiles.  Callers that
        need comparable numbers (e.g. per-arm replays) should pass their own
        isolated directory and content-addressed seed names.
        """
        self.app_info = app_info
        self.inst = inst
        self.analysis_dir = analysis_dir or inst.analysis_dir
        self.ignore_source_regex = ignore_source_regex
        self.logger = ac2_logging.logger('coverage_runner')
        os.makedirs(self.analysis_dir, exist_ok=True)

    def _ignore_flags(self) -> List[str]:
        if self.ignore_source_regex:
            return ['-ignore-filename-regex=' + self.ignore_source_regex]
        return []

    # COVERAGE_PROFILE_CACHE=<dir> (opt-in, 2026-11-05): a profile cache shared by every measure that sets it,
    # keyed by the coverage binary (path, size, mtime), the run's command line minus the seed path, its env
    # vars, the run timeout and the seed's content. A measure then replays only seeds no earlier measure ran
    # (libzahl: each full replay of ~840 seeds took ~33 min, and every stage and LLM round re-measured the
    # whole union). Only complete runs are stored (non-empty profile, no timeout). Entries are hard links
    # (copies across filesystems) and are never written in place: run_one unlinks its target before running.
    def _cache_key(self, seed_file: str, cmd: List[str], env_vars: dict) -> Optional[str]:
        cache = os.environ.get('COVERAGE_PROFILE_CACHE')
        if not cache:
            return None
        import hashlib
        exe = os.path.realpath(self.inst.executable)
        try:
            st = os.stat(exe)
            with open(seed_file, 'rb') as fh:
                seed_digest = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            return None
        h = hashlib.sha256()
        h.update(json.dumps([exe, st.st_size, int(st.st_mtime),
                             [a for a in cmd if a != seed_file],
                             sorted((k, str(v)) for k, v in env_vars.items() if k != 'LLVM_PROFILE_FILE'),
                             self.app_info.soft_timeout + self.app_info.hard_timeout]).encode())
        h.update(seed_digest.encode())
        key = h.hexdigest()
        return os.path.join(cache, key[:2], key + PROFRAW_SUFFIX)

    @staticmethod
    def _link_or_copy(src: str, dst: str) -> None:
        import shutil
        tmp = dst + '.tmp%d.%d' % (os.getpid(), __import__('threading').get_ident())
        try:
            os.link(src, tmp)
        except OSError:
            shutil.copyfile(src, tmp)
        os.replace(tmp, dst)

    def _profraw_path(self, seed_file: str) -> str:
        return os.path.join(self.analysis_dir,
                            os.path.basename(seed_file) + PROFRAW_SUFFIX)

    def profdata_path(self) -> str:
        return os.path.join(self.analysis_dir, PROFDATA_FILENAME)

    def missing_profiles(self, seed_files: List[str]) -> List[str]:
        """Seeds in *seed_files* that have no .profraw in the cache.

        run_all() logs individual run failures but keeps going, and
        merge_profiles() merges whatever exists -- so a caller that needs a
        *complete* measurement (one profile per input, no silent undercount)
        must check this is empty before trusting the merge.
        """
        return [s for s in seed_files
                if not os.path.exists(self._profraw_path(s))]

    def run_one(self, seed_file: str) -> bool:
        """Run the app with one seed file, writing a .profraw coverage file.

        Returns True on success (profraw was written), False otherwise.
        A non-zero app exit code is not treated as failure — the app may crash
        on malformed inputs and still produce useful coverage data.
        """
        profraw = self._profraw_path(seed_file)
        info = add_standard_analysis(self.app_info, seed_file, inst=self.inst)
        cmd = cmd_lst_from_info(info, seed_file)

        env = {**os.environ}
        if os.environ.get('COMFORT_MAX_ALLOC_MB', '256') != '0':   # per-allocation cap in the DFSan allocator (2026-11-12: one hiredis input used 2.8 GB in the measurement binary, the container was OOM-killed); COMFORT_MAX_ALLOC_MB=0 turns it off
            env.setdefault('DFSAN_OPTIONS', 'max_allocation_size_mb=' + os.environ.get('COMFORT_MAX_ALLOC_MB', '256'))
        env_vars = get_env_vars(info)
        for k, v in env_vars.items():
            env[k] = v
        # A request above the cap (or DFSan's own 1 TB ceiling) returns NULL, as malloc does natively,
        # instead of ending the process with no profile (2026-11-20: 5,278 of 12,244 hiredis seeds).
        if 'allocator_may_return_null=' not in env.get('DFSAN_OPTIONS', ''):
            env['DFSAN_OPTIONS'] = ':'.join(x for x in (env.get('DFSAN_OPTIONS'), 'allocator_may_return_null=1') if x)
        env['LLVM_PROFILE_FILE'] = profraw

        cached = self._cache_key(seed_file, cmd, env_vars)
        if cached and os.path.exists(cached) and os.path.getsize(cached) > 0:
            self._link_or_copy(cached, profraw)
            self.logger.debug("profile cache hit: %s", os.path.basename(seed_file))
            return True
        if cached and os.path.lexists(profraw):
            os.remove(profraw)   # never let the runtime write into a file that may be a cache link
        timed_out = False

        self.logger.debug("Running: %s", ' '.join(cmd))

        timeout = self.app_info.soft_timeout + self.app_info.hard_timeout

        try:
            subprocess.run(
                cmd,
                env=env,
                timeout=timeout,
                preexec_fn=_no_core_dumps,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            self.logger.warning("Timed out running %s on %s",
                                self.inst.executable,
                                os.path.basename(seed_file))
        except Exception:
            self.logger.exception("Error launching %s on %s",
                                  self.inst.executable,
                                  os.path.basename(seed_file))
            return False

        if not os.path.exists(profraw):
            self.logger.warning("No profraw written for %s",
                                os.path.basename(seed_file))
            return False

        if cached and not timed_out and os.path.getsize(profraw) > 0:
            try:
                os.makedirs(os.path.dirname(cached), exist_ok=True)
                self._link_or_copy(profraw, cached)
            except OSError:
                self.logger.warning("could not store %s in the profile cache", os.path.basename(seed_file))
        self.logger.debug("profraw written: %s", profraw)
        return True

    def _seeds_match_existing(self, seed_files: List[str]) -> bool:
        """Return True iff the existing .profraw files exactly match seed_files.

        Matching is done by seed basename: seed /path/to/foo.png is expected to
        produce foo.png.profraw.  The sets must be identical — no extra profraw
        files, no missing ones.
        """
        expected = {os.path.basename(s) + PROFRAW_SUFFIX for s in seed_files}
        jobs_env = int(os.environ.get('COVERAGE_REPLAY_JOBS', '1') or 1)
        existing = {
            os.path.basename(p)
            for p in glob.glob(os.path.join(self.analysis_dir, '*' + PROFRAW_SUFFIX))
            # parallel mode: an empty cached profile is a killed run, not a result; rerun it
            if jobs_env <= 1 or os.path.getsize(p) > 0 or os.path.exists(p + TIMED_OUT_SUFFIX)
        }
        return expected == existing

    def run_all(self, seed_files: List[str], force: bool = False) -> None:
        """Run the app on every seed in the list.

        Profraw files are cached in the analysis directory and never deleted
        automatically — even seeds not in the current request are kept so
        that switching between e.g. a single seed and the full corpus doesn't
        force expensive re-runs.  Only the requested seeds are merged into
        the final report (see merge_profiles).

        Pass ``force=True`` (``--force`` on the CLI) to re-run all requested
        seeds even if cached profiles exist.  Use ``--rebuild`` to also
        recompile the coverage binary.
        """
        # Invalidate merged profdata since the seed set may have changed
        profdata = self.profdata_path()
        if os.path.exists(profdata):
            os.remove(profdata)

        if force:
            # Delete profraw files for the requested seeds so they get re-run
            for s in seed_files:
                p = self._profraw_path(s)
                if os.path.exists(p):
                    os.remove(p)
                if os.path.exists(p + TIMED_OUT_SUFFIX):
                    os.remove(p + TIMED_OUT_SUFFIX)

        jobs_env = int(os.environ.get('COVERAGE_REPLAY_JOBS', '1') or 1)
        existing = {
            os.path.basename(p)
            for p in glob.glob(os.path.join(self.analysis_dir, '*' + PROFRAW_SUFFIX))
            # parallel mode: an empty cached profile is a killed run, not a result; rerun it
            if jobs_env <= 1 or os.path.getsize(p) > 0 or os.path.exists(p + TIMED_OUT_SUFFIX)
        }

        # Figure out which seeds still need to be run
        to_run = [
            s for s in seed_files
            if os.path.basename(s) + PROFRAW_SUFFIX not in existing
        ]

        if not to_run:
            self.logger.info(
                "All %d seed(s) already have cached profiles — reusing",
                len(seed_files))
            return

        cached = len(seed_files) - len(to_run)
        if cached:
            self.logger.info(
                "Reusing %d cached profile(s), running %d new seed(s)",
                cached, len(to_run))

        total = len(to_run)
        # COVERAGE_REPLAY_JOBS > 1 (opt-in, 2026-11-05): replay seeds in parallel. Each run writes its own
        # .profraw, so the merged profile is the same as the serial one; slow targets (libzahl under the
        # DFSan+llvm-cov build: 3-9 s per input) went from ~50 min to minutes per measure.
        jobs = int(os.environ.get('COVERAGE_REPLAY_JOBS', '1') or 1)
        if jobs > 1 and total > 1:
            import concurrent.futures
            self.logger.info("Running %d seed(s) with %d parallel job(s)", total, jobs)
            with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
                list(ex.map(self.run_one, to_run))
            # a run killed at the timeout under parallel load leaves an empty .profraw (= zero coverage);
            # rerun those alone so the parallel replay is never less complete than the serial one
            again = [s for s in to_run if not os.path.exists(self._profraw_path(s))
                     or os.path.getsize(self._profraw_path(s)) == 0]
            if again:
                self.logger.info("Re-running %d seed(s) serially after empty/missing profiles", len(again))
                for s in again:
                    if os.path.exists(self._profraw_path(s)): os.remove(self._profraw_path(s))
                    self.run_one(s)
                    # still nothing when run alone: a real timeout. Mark it so later measures of this
                    # directory do not run it again (2026-11-19: lil re-ran the same ~130 seeds alone at
                    # 14 s each in every AFL++ round, 30 min per round)
                    p = self._profraw_path(s)
                    if not os.path.exists(p) or os.path.getsize(p) == 0:
                        open(p, 'ab').close(); open(p + TIMED_OUT_SUFFIX, 'w').close()
            return
        for i, seed_file in enumerate(to_run, 1):
            self.logger.info("[%d/%d] Running on %s", i, total,
                             os.path.basename(seed_file))
            self.run_one(seed_file)

    def merge_profiles(self, seed_files: Optional[List[str]] = None) -> Optional[str]:
        """Merge .profraw files into merged.profdata.

        If seed_files is given, only the profraw files corresponding to those
        seeds are merged (the analysis directory may contain cached profiles
        from other runs — those are left on disk but excluded from this merge).
        If seed_files is None, all profraw files in the directory are merged.

        Returns the path to the merged profdata file, or None on failure.
        """
        if seed_files is not None:
            profraw_files = sorted(
                self._profraw_path(s) for s in seed_files
                if os.path.exists(self._profraw_path(s))
            )
        else:
            profraw_files = sorted(
                glob.glob(os.path.join(self.analysis_dir, '*' + PROFRAW_SUFFIX))
            )
        if not profraw_files:
            self.logger.error("No .profraw files found in %s", self.analysis_dir)
            return None

        profdata = self.profdata_path()
        # the file names go through a list file: tens of thousands of them exceed the argv limit (E2BIG)
        listing = profdata + '.inputs'
        with open(listing, 'w') as lf:
            lf.write('\n'.join(profraw_files) + '\n')
        cmd = ['llvm-profdata', 'merge', '-sparse', '--input-files=' + listing, '-o', profdata]
        self.logger.debug("Merging %d profiles listed in %s", len(profraw_files), listing)

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-profdata failed:\n%s", result.stderr)
            return None

        self.logger.info("Merged %d profraw file(s) into %s",
                         len(profraw_files), profdata)
        return profdata

    def get_report(self, profdata_path: str) -> Optional[str]:
        """Run llvm-cov report and return the output as a string.

        Returns None on failure.
        """
        cmd = [
            'llvm-cov', 'report',
            self.inst.executable,
            '-instr-profile=' + profdata_path,
        ] + self._ignore_flags()
        self.logger.debug("Running: %s", ' '.join(cmd))

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-cov report failed:\n%s", result.stderr)
            return None

        # llvm-cov appends a "Files which contain no functions:" section —
        # drop those lines since zero-function files add no useful information,
        # but keep the TOTAL summary line that follows.
        lines = []
        skipping = False
        for line in result.stdout.splitlines(keepends=True):
            if line.startswith('Files which contain no functions:'):
                skipping = True
            if skipping and (line.startswith('---') or line.startswith('TOTAL')):
                skipping = False
            if not skipping:
                lines.append(line)
        return ''.join(lines)

    def get_show(self,
                 profdata_path: str,
                 output_format: str = 'text',
                ) -> Optional[str]:
        """Run llvm-cov show and return annotated source as a string.

        output_format can be 'text' (default) or 'html'.
        Returns None on failure.
        """
        cmd = [
            'llvm-cov', 'show',
            self.inst.executable,
            '-instr-profile=' + profdata_path,
            '-format=' + output_format,
        ] + self._ignore_flags()
        self.logger.debug("Running: %s", ' '.join(cmd))

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-cov show failed:\n%s", result.stderr)
            return None

        return result.stdout

    def _get_source_files(self, profdata_path: str) -> List[str]:
        """Return absolute paths of source files that have coverage data.

        Paths are retrieved from llvm-cov export and filtered to files that
        exist on disk (headers without functions are excluded automatically
        because they produce no entries in the export).
        """
        cmd = [
            'llvm-cov', 'export',
            self.inst.executable,
            '-instr-profile=' + profdata_path,
            '-summary-only',
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.warning("llvm-cov export failed: %s", result.stderr)
            return []
        try:
            data = json.loads(result.stdout)
            return [
                f['filename']
                for f in data['data'][0]['files']
                if os.path.exists(f['filename'])
            ]
        except (KeyError, IndexError, ValueError) as exc:
            self.logger.warning("Failed to parse llvm-cov export output: %s", exc)
            return []

    def get_functions_report(self, profdata_path: str) -> Optional[str]:
        """Run llvm-cov report --show-functions and return the output.

        Each section is headed by the source file path (made relative to the
        instance directory so it matches the paths in get_report()) followed
        by a per-function table of Regions / Lines / Branches coverage.

        Returns None on failure.
        """
        source_files = self._get_source_files(profdata_path)
        if not source_files:
            self.logger.error("No source files found for --show-functions report")
            return None

        cmd = [
            'llvm-cov', 'report',
            self.inst.executable,
            '-instr-profile=' + profdata_path,
            '--show-functions',
        ] + self._ignore_flags() + source_files

        self.logger.debug("Running: %s", ' '.join(cmd))
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-cov report --show-functions failed:\n%s",
                              result.stderr)
            return None

        # Strip the instance directory prefix so paths match get_report() output,
        # then drop file sections that have no function rows (e.g. headers).
        prefix = self.inst.inst_dir.rstrip('/') + '/'
        output = result.stdout.replace(prefix, '')
        return _drop_empty_file_sections(output)


class PersistentServerCoverageRunner:
    """Runs a coverage-instrumented server app *once*, streams many clients
    against it, and exposes a "did covered-region count grow?" signal.

    Intended use: phase 2 of the coverage-filtered branch flipper pipeline.
    Each phase 1 candidate is fed through the live server; survivors are the
    ones that increase ``snapshot_region_count()`` over the running baseline.

    Unlike :class:`ServerCoverageRunner`, which pays the full server
    start/stop cost per seed, this class amortises startup across the whole
    candidate corpus — critical for slow-to-start benchmarks like mavrelay.

    Continuous-mode profiling is what makes this work.  Normal LLVM coverage
    only writes the .profraw on ``atexit``; while the server is alive the
    in-memory counters are invisible to any external reader.  LLVM's
    continuous mode (enabled when ``LLVM_PROFILE_FILE`` contains the ``%c``
    marker) mmap's the profraw file and has counter updates go directly
    through the mapping, so any external process can snapshot the file and
    see the current counter state without touching the server.

    **Required build flags.** The target binary *must* have been compiled
    with ``-mllvm -runtime-counter-relocation`` (at compile+link time).
    This is added globally in ``benchmark-apps/hybrid/scripts/Makefile.coverage``
    so apps that pull ``COVERAGE_FLAGS`` through the usual Makefile chain
    inherit it automatically — but if you build a coverage target out-of-band
    (e.g. a raw CMake tree that caches its CFLAGS on the first configure)
    you'll need to ``--rebuild`` to pick it up.  Very recent clangs also
    expose a ``-fprofile-continuous`` driver flag; clang 19.1.2 (currently
    used for mavrelay) does NOT have that driver flag and needs the raw
    ``-mllvm`` option above.  Without this flag the LLVM runtime errors out
    at startup when it sees ``%c`` in ``LLVM_PROFILE_FILE``.

    See ``experiments/coverage/filter_candidates.py`` for the corresponding
    phase 2 driver.
    """

    def __init__(self,
                 app_info: ServerInfo,
                 inst: 'BuildableAppInstance',
                 ignore_source_regex: Optional[str] = None,
                 server_startup_wait: float = 1.0,
                 client_timeout: int = 30,
                 ) -> None:
        self.app_info = app_info
        self.inst = inst
        self.analysis_dir = inst.analysis_dir
        self.ignore_source_regex = ignore_source_regex
        self.server_startup_wait = server_startup_wait
        self.client_timeout = client_timeout
        self.logger = ac2_logging.logger('persistent_server_coverage_runner')
        os.makedirs(self.analysis_dir, exist_ok=True)

        self._proc: Optional[subprocess.Popen] = None
        self._setup_done = False
        # Fixed path pattern for the live profraw — the %c marker is what
        # activates continuous mode at runtime.  See class docstring.
        self._profraw_template = os.path.join(
            self.analysis_dir,
            PERSISTENT_PROFRAW_FILENAME.replace('.profraw', '-%c.profraw'))
        self._profdata = os.path.join(self.analysis_dir,
                                      PERSISTENT_PROFDATA_FILENAME)

    # ---- setup/cleanup helpers (copy of ServerCoverageRunner's) -------------

    def _run_setup(self) -> bool:
        setup = self.app_info.app_setup
        if setup is None:
            return True
        if callable(setup):
            return setup(setup=True)
        for cmd_str in setup:
            ret = subprocess.run(cmd_str.split(), capture_output=True)
            if ret.returncode != 0:
                self.logger.error("app_setup command failed: %s", cmd_str)
                return False
        return True

    def _run_cleanup(self) -> bool:
        cleanup = self.app_info.app_cleanup
        if cleanup is None:
            return True
        if callable(cleanup):
            return cleanup(cleanup=True)
        for cmd_str in cleanup:
            ret = subprocess.run(cmd_str.split(), capture_output=True)
            if ret.returncode != 0:
                self.logger.error("app_cleanup command failed: %s", cmd_str)
                return False
        return True

    # ---- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Run app_setup, start the coverage-instrumented server.

        Raises RuntimeError if setup fails or the server exits before it
        becomes ready.
        """
        from time import sleep

        if self._proc is not None:
            raise RuntimeError("Persistent server already started")

        # Remove any stale profraw files from a previous run so the baseline
        # starts from zero.
        for p in glob.glob(os.path.join(self.analysis_dir,
                                        'persistent_server*.profraw')):
            os.remove(p)
        if os.path.exists(self._profdata):
            os.remove(self._profdata)

        # Anchor add_standard_analysis against the empty string — same
        # placeholder the existing ServerCoverageRunner gets away with when
        # building the server command (no seed is passed).
        info = add_standard_analysis(self.app_info, '', inst=self.inst)
        server_cmd = cmd_lst_from_info(info, None)

        env = {**os.environ}
        for k, v in get_env_vars(info).items():
            env[k] = v
        env['LLVM_PROFILE_FILE'] = self._profraw_template

        if not self._run_setup():
            raise RuntimeError("app_setup failed")
        self._setup_done = True

        self.logger.info("Starting persistent coverage server: %s",
                         ' '.join(server_cmd))
        self._proc = do_popen(server_cmd, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        sleep(self.server_startup_wait)

        if self._proc.poll() is not None:
            try:
                _, stderr = self._proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stderr = b''
            self._proc = None
            self._run_cleanup()
            self._setup_done = False
            raise RuntimeError(
                "Persistent coverage server exited immediately. "
                "Common cause: the binary was built without "
                "-mllvm -runtime-counter-relocation, so %c in "
                "LLVM_PROFILE_FILE errors out at startup.  stderr:\n%s"
                % (stderr or b'').decode('utf-8', errors='replace'))

    def stop(self) -> None:
        """Stop the server and run app_cleanup.  Idempotent."""
        if self._proc is not None:
            if self._proc.poll() is None:
                self.logger.info("Stopping persistent coverage server")
                # SIGINT so LLVM's atexit handler runs and flushes any
                # un-mmap'd counter state.  Continuous mode keeps counters
                # live on disk already, but the final flush doesn't hurt.
                self._proc.send_signal(signal.SIGINT)
                try:
                    self._proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait()
            else:
                self._proc.wait()
            self._proc = None

        if self._setup_done:
            self._run_cleanup()
            self._setup_done = False

    def __enter__(self) -> 'PersistentServerCoverageRunner':
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # ---- client feeding -----------------------------------------------------

    def feed(self, seed_file: str) -> bool:
        """Run one client invocation against the live server with this seed.

        Returns True if the client completed (even nonzero exit), False if
        it timed out or the server died while we were running.  The server's
        in-memory counters are updated as a side effect; call
        ``snapshot_region_count()`` afterwards to see whether anything new
        was covered.
        """
        from time import sleep

        if self._proc is None:
            raise RuntimeError("Persistent server not started")
        if self._proc.poll() is not None:
            self.logger.error("Persistent server has exited (rc=%d); cannot feed",
                              self._proc.returncode)
            return False

        info = add_standard_analysis(self.app_info, seed_file, inst=self.inst)
        client_cmd = client_cmd_from_info(info, seed_file)
        self.logger.debug("Feeding %s via %s", os.path.basename(seed_file),
                          ' '.join(client_cmd))

        try:
            subprocess.run(
                client_cmd,
                timeout=self.client_timeout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            self.logger.warning("Client timed out for %s",
                                os.path.basename(seed_file))
            return False
        except Exception:
            self.logger.exception("Error feeding client for %s",
                                  os.path.basename(seed_file))
            return False

        # Give the server a server_wait slice to finish processing the
        # input before we snapshot coverage.  Matters for servers that read
        # asynchronously and may not have drained the socket by the time
        # the client exits.
        server_wait = getattr(self.app_info, 'server_wait', None)
        if server_wait:
            sleep(server_wait)

        return True

    # ---- coverage snapshotting ---------------------------------------------

    def _live_profraw_path(self) -> Optional[str]:
        """Return the path to the currently-live profraw.

        In continuous mode the filename on disk may differ slightly from
        the template we passed in (the runtime strips ``%c``), so we glob
        for the single profraw we expect in the analysis dir.
        """
        candidates = glob.glob(os.path.join(self.analysis_dir,
                                            'persistent_server*.profraw'))
        if not candidates:
            return None
        candidates.sort(key=os.path.getmtime, reverse=True)
        return candidates[0]

    def snapshot_region_count(self) -> Optional[int]:
        """Merge the live profraw and return total covered region count.

        Returns None if no profraw exists yet or any tool invocation fails.
        The returned count is monotonic over the lifetime of a single
        server process: once a region is covered its counter stays nonzero,
        so feeding more inputs can only grow the count.
        """
        profraw = self._live_profraw_path()
        if profraw is None or not os.path.exists(profraw):
            self.logger.warning("No live profraw found in %s", self.analysis_dir)
            return None

        merge_cmd = ['llvm-profdata', 'merge', '-sparse', profraw,
                     '-o', self._profdata]
        result = subprocess.run(merge_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-profdata merge failed:\n%s", result.stderr)
            return None

        export_cmd = [
            'llvm-cov', 'export', '--summary-only',
            '-instr-profile=' + self._profdata,
            self.inst.executable,
        ]
        if self.ignore_source_regex:
            export_cmd.append('-ignore-filename-regex=' + self.ignore_source_regex)
        result = subprocess.run(export_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.logger.error("llvm-cov export failed:\n%s", result.stderr)
            return None

        try:
            data = json.loads(result.stdout)
            totals = data['data'][0]['totals']
            return int(totals['regions']['covered'])
        except (KeyError, IndexError, ValueError) as exc:
            self.logger.error("Failed to parse llvm-cov export output: %s", exc)
            return None


class ServerCoverageRunner(CoverageRunner):
    """Coverage runner for server apps (ServerInfo).

    For each seed, this runner:
    1. Runs app_setup (if any)
    2. Starts the server as a background process
    3. Runs the client with the seed file
    4. Waits server_wait seconds, then kills the server if still alive
    5. Runs app_cleanup (if any)
    """

    def __init__(self, app_info: ServerInfo, inst: 'BuildableAppInstance',
                 ignore_source_regex: Optional[str] = None) -> None:
        # Bypass the AppInfo type annotation on the parent — the rest of the
        # interface (merge_profiles, get_report, etc.) works identically.
        self.app_info = app_info  # type: ignore[assignment]
        self.inst = inst
        self.analysis_dir = inst.analysis_dir
        self.ignore_source_regex = ignore_source_regex
        self.logger = ac2_logging.logger('server_coverage_runner')
        os.makedirs(self.analysis_dir, exist_ok=True)

    def _run_setup(self) -> bool:
        setup = self.app_info.app_setup
        if setup is None:
            return True
        if callable(setup):
            return setup(setup=True)
        for cmd_str in setup:
            ret = subprocess.run(cmd_str.split(), capture_output=True)
            if ret.returncode != 0:
                self.logger.error("app_setup command failed: %s", cmd_str)
                return False
        return True

    def _run_cleanup(self) -> bool:
        cleanup = self.app_info.app_cleanup
        if cleanup is None:
            return True
        if callable(cleanup):
            return cleanup(cleanup=True)
        for cmd_str in cleanup:
            ret = subprocess.run(cmd_str.split(), capture_output=True)
            if ret.returncode != 0:
                self.logger.error("app_cleanup command failed: %s", cmd_str)
                return False
        return True

    def run_one(self, seed_file: str) -> bool:
        """Run the server+client with one seed file, writing a .profraw file."""
        from time import sleep

        profraw = self._profraw_path(seed_file)
        info = add_standard_analysis(self.app_info, seed_file, inst=self.inst)

        # Build server command (no seed param — seed goes to client)
        server_cmd = cmd_lst_from_info(info, None)

        env = {**os.environ}
        for k, v in get_env_vars(info).items():
            env[k] = v
        env['LLVM_PROFILE_FILE'] = profraw

        if not self._run_setup():
            self.logger.error("app_setup failed for %s", os.path.basename(seed_file))
            return False

        try:
            # Start server in background
            self.logger.debug("Starting server: %s", ' '.join(server_cmd))
            proc = do_popen(server_cmd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            # Give the server a moment to bind its port
            sleep(1)

            if proc.poll() is not None:
                self.logger.warning("Server exited immediately (rc=%d) for %s",
                                    proc.returncode, os.path.basename(seed_file))
                self._run_cleanup()
                return False

            # Build and run the client command with the seed file
            client_cmd = client_cmd_from_info(info, seed_file)
            self.logger.debug("Running client: %s", ' '.join(client_cmd))

            try:
                subprocess.run(
                    client_cmd,
                    timeout=30,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                self.logger.warning("Client timed out for %s",
                                    os.path.basename(seed_file))

            # Wait for server to finish, then kill if still alive
            server_wait = self.app_info.server_wait
            if proc.poll() is None and server_wait is not None:
                sleep(server_wait)

            if proc.poll() is None:
                self.logger.debug("Stopping server after processing %s",
                                  os.path.basename(seed_file))
                # Use SIGINT so the LLVM coverage runtime's atexit handler
                # runs and writes the profraw file. SIGTERM often skips it.
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                proc.wait()

        except Exception:
            self.logger.exception("Error running server+client on %s",
                                  os.path.basename(seed_file))
            self._run_cleanup()
            return False

        self._run_cleanup()

        if not os.path.exists(profraw):
            self.logger.warning("No profraw written for %s",
                                os.path.basename(seed_file))
            return False

        self.logger.debug("profraw written: %s", profraw)
        return True
