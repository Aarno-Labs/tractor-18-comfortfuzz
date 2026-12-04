#!/usr/bin/env python
"""Defines a DFSanRunner class for instrumenting apps with LLVM's DFSan instrumentation"""
import os
import sys
import threading
import time

from typing import (
    Iterable, List, Optional, Dict, Tuple, Any, Set,
    cast, TYPE_CHECKING, Type, Union,
)
from typing_extensions import Literal

import simplejson as json

import ac2_logging
from util.runner_util import (
    execute_command_str,
)
from util.sinks import (
    Sink,
    MallocSink,
    IndexSink,
    LoopAccessSink,
    MemtransferSink,
    DataSink,
    InputSink,
    StringSink,
    OverReadSink
)

import util.types as ts
from util.comfort_json import open_maybe_gzip
from util.app_info.app_info_util import (
    AppInfo,
    ServerInfo,
    OSSFuzzInfo,
    AppInfoForAnalysis,
    ServerInfoForAnalysis,
    OSSFuzzInfoForAnalysis,
)
from util.app_info.env_vars_util import (
    get_env_vars,
    push_env_vars,
    reset_env_vars,
)
from util.app_runner import (
    get_app_runner,
    stage_file,
)
from util.experiment_util import (
    get_local_file_for_experiment,
    get_critical_bytes_file_path,
    get_calcs_file_path,
)


DEF_DFSAN_PARSER = "dfsan_parse"
DEF_BYTECODE_FOLDER = "bytecode"

if TYPE_CHECKING:
    from typing_extensions import Literal
    from mypy_extensions import TypedDict

    DFSanParamsEntry = TypedDict('DFSanParamsEntry',
                                 {'bytecode_path': str,
                                  'parser_cmd': List[str],
                                 })
else:
    DFSanParamsEntry = None


class _ParserTimer:
    """Context manager that shows live running timers on the terminal.

    All active timers are shown on a single line on /dev/tty, refreshed every
    second using \\r so it overwrites itself in place.  Multiple concurrent
    timers are separated by " | ".  When a timer finishes its "took X.XXXs"
    line is written to stderr (so tee picks it up); the remaining timers
    continue ticking on the same line.

    Using a single \\r-overwritten line (no cursor-up) means log lines written
    via stderr between ticks are never erased — they simply push the timer
    display to a new row on the next tick.

    Falls back to simple newline-per-update behaviour when /dev/tty is
    unavailable.
    """
    _lock = threading.Lock()
    _active: Dict[int, Tuple[str, float]] = {}
    _next_id: int = 0
    # Write live timer output to /dev/tty so it reaches the terminal even when
    # stderr is piped (e.g. tee). Fall back to stderr if /dev/tty is unavailable.
    try:
        _tty = open('/dev/tty', 'w')
        _is_tty = True
    except OSError:
        _tty = sys.stderr  # type: ignore[assignment]
        _is_tty = False

    def __init__(self, label: str, logger) -> None:
        self._label = label
        self._logger = logger
        self._stop = threading.Event()
        self._t0: float = 0.0
        self._thread: threading.Thread
        self._slot_id: int = 0

    @classmethod
    def _write_status(cls) -> None:
        """Overwrite the current terminal line with all active timer statuses.

        Uses \\r to return to column 0, then \\033[K to erase to end-of-line,
        then writes the combined status.  Leaves the cursor at column 0 so
        that any subsequent stderr write starts at the beginning of the line
        (overwriting the timer text) rather than appending to it.  The timer
        will redraw itself on the next tick on whatever line the cursor is on.
        """
        now = time.monotonic()
        parts = [f"{label}... {now - t0:.0f}s" for label, t0 in cls._active.values()]
        status = " | ".join(parts)
        cls._tty.write(f"\r\033[K{status}\r")
        cls._tty.flush()

    # --- instance interface ---

    def __enter__(self) -> '_ParserTimer':
        self._t0 = time.monotonic()
        with _ParserTimer._lock:
            self._slot_id = _ParserTimer._next_id
            _ParserTimer._next_id += 1
            _ParserTimer._active[self._slot_id] = (self._label, self._t0)
            if _ParserTimer._is_tty:
                _ParserTimer._write_status()
            else:
                _ParserTimer._tty.write(f"{self._label}...\n")
                _ParserTimer._tty.flush()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_) -> None:
        self._stop.set()
        self._thread.join()
        elapsed = time.monotonic() - self._t0
        with _ParserTimer._lock:
            del _ParserTimer._active[self._slot_id]
            if _ParserTimer._is_tty:
                # Clear the in-place timer line so the "took" message from
                # stderr starts at column 0 on a clean line.
                _ParserTimer._tty.write("\r\033[K")
                _ParserTimer._tty.flush()
            sys.stderr.write(f"{self._label} took {elapsed:.3f}s\n")
            sys.stderr.flush()
            if _ParserTimer._is_tty and _ParserTimer._active:
                _ParserTimer._write_status()
        self._logger.debug("%s took %.3fs", self._label, elapsed)

    def _run(self) -> None:
        while not self._stop.wait(1.0):
            with _ParserTimer._lock:
                if _ParserTimer._is_tty:
                    _ParserTimer._write_status()
                else:
                    elapsed = time.monotonic() - self._t0
                    _ParserTimer._tty.write(f"\r{self._label}... {elapsed:.0f}s")
                    _ParserTimer._tty.flush()


# stderr text that positively names memory exhaustion.  A signal alone is not
# evidence: SIGABRT from a parser assertion or SIGSEGV must stay unexcused.
# Under prlimit --as Z3 hands back a null AST instead of throwing, so the
# to_expr assertion is the usual face of exhaustion; only counted when the
# memory bound is armed.
_OOM_EVIDENCE = (b'bad_alloc', b'out of memory',
                 b'z3++.h:1973: z3::expr z3::to_expr(context&, Z3_ast)')


def parse_failure_signature(ret: int, stderr: Optional[bytes],
                            parse_timeout: Optional[str],
                            parse_mem_mb: Optional[str]) -> Optional[str]:
    """FATAL line naming the armed bound a dfsan_parse failure hit, else None.

    The prefixes are matched by orchestrate.UNTRACEABLE_SIGNATURES; only a
    failure the bound can vouch for may carry one.
    """
    if parse_timeout and ret in (124, 137):
        return ("FATAL: dfsan_parse timed out after %ss "
                "(DFSAN_PARSE_TIMEOUT_S bounded parse)" % parse_timeout)
    if parse_mem_mb and any(sig in (stderr or b'') for sig in _OOM_EVIDENCE):
        return ("FATAL: dfsan_parse exceeded resource bound "
                "(DFSAN_PARSE_MEM_MB=%s): exit %d" % (parse_mem_mb, ret))
    return None


# Address-space cap for dfsan_parse; 0 disables.  Sized so two parses
# (calcs_parallelism) plus the driver fit the 32 GB container cgroup.
PARSE_MEM_MB = os.getenv('DFSAN_PARSE_MEM_MB', '12288')
# Optional trace-size cap (0 = off); memory, not trace size, is the hazard.
TRACE_MAX_BYTES = int(os.getenv('DFSAN_TRACE_MAX_MB', '0')) << 20


class DFSanRunner(ts.RunnerTy):
    NextID = 0
    ParserCmdBySinkType = {
        MallocSink: "-malloc",
        IndexSink: "-index",
        LoopAccessSink: "-index",
        MemtransferSink: "-memtransfer",
        DataSink: "-data",
        InputSink: "-input",
        StringSink: "-string",
        OverReadSink: "-overRead",
    }

    # Special options to set in DFSAN_OPTIONS when running
    # the program when we're interested in these sink types.
    # Note that these are only set at calcs time, for no other
    # reason that:
    # - For string sinks we don't do critical bytes
    # - We never want to enable memtransfer taint when computing
    # critical bytes.
    # If this becomes too awkward in the future we can narrow
    # down the scope of this dict as needed.
    DFSanOptionsBySinkType = {
        StringSink: "strict_data_dependencies=0",
        OverReadSink: "should_taint_overreads=1",
    }

    def __init__(self,
                 info_in: ts.AppInfoForAnalysisTy,
                 sink_types: Iterable[Type[Sink]],
                 app_runner: Optional[ts.AppRunner] = None
                ) -> None:
        if app_runner:
            raise NotImplementedError("We don't support dfsan with non-global app runner")

        self.info: Union[AppInfoForAnalysis, ServerInfoForAnalysis, OSSFuzzInfoForAnalysis]
        if not isinstance(info_in, (AppInfoForAnalysis, ServerInfoForAnalysis,
                                    OSSFuzzInfoForAnalysis)):
            raise NotImplementedError("Unsupported app info type: %s" % type(info_in))

        self.info = info_in
        self.app_runner = get_app_runner(self.info)

        self.id = self.NextID
        DFSanRunner.NextID += 1

        self.parser = DEF_DFSAN_PARSER

        # Validate passed sink types
        if any(sink_type not in self.ParserCmdBySinkType for sink_type in sink_types):
            raise NotImplementedError("At least one unsupported sink type %s" % (sink_types,))

        self.sink_types = list(sink_types)
        # Seeds whose trace or parse hit a bound (DFSAN_TRACE_MAX_MB,
        # DFSAN_PARSE_MEM_MB, DFSAN_PARSE_TIMEOUT_S): a property of the
        # input, so callers need not retry the missing calcs file.
        self.bounded_seeds: Set[str] = set()

        # Dedupe CLI flags (e.g. IndexSink and LoopAccessSink both map to -index).
        _seen: set = set()
        self.parser_sink_types_cmd = []
        for sink_type in self.sink_types:
            flag = self.ParserCmdBySinkType[sink_type]
            if flag in _seen:
                continue
            _seen.add(flag)
            self.parser_sink_types_cmd.append(flag)

        # See if the passed sinks need special DFSAN_OPTIONS in calcs mode
        extra_options = []
        for sink_type in sink_types:
            if sink_type not in self.DFSanOptionsBySinkType:
                continue
            extra_options.append(self.DFSanOptionsBySinkType[sink_type])

        if extra_options:
            self.calcs_dfsan_options = extra_options
        else:
            self.calcs_dfsan_options = []

        self.bytecode_path = os.path.join(self.info.inst.get_runtime_base_folder(),
                                          DEF_BYTECODE_FOLDER)
        # Whether we're expecting a misbehaving input file or not.
        # If this is True, we won't pass -resilient to the parser.
        self.benign_input = False

        # Optional substring filter: when non-empty, dfsan_parse only emits
        # sinks and runs loop analysis for functions whose name contains this
        # string.  Dramatically reduces parse time when targeting one function.
        self.sink_function_filter: str = ""


    def set_benign_input(self, benign_input):
        #type: (bool) -> None
        """Whether we're expecting a misbehaving input file or not.

        If this is True, we won't pass -resilient to the parser.
        """
        self.benign_input = benign_input


    def set_parser(self, parser_in):
        #type: (str) -> DFSanRunner
        """Sets the program to parse trace files

        By default we assume `dfsan_parse` is in your $PATH"""
        self.parser = parser_in
        return self


    def get_parser_cmd(self, trace_fn, *args):
        #type: (str, str) -> List[str]
        """Returns a list with the command to run the parser

        Pass any extra arguments you'd like as additional positional
        parameters to this function.
        """
        parser_cmd = [self.parser,
                      trace_fn,
                      "-quiet",
                      "-bytecode-loc=%s" % self.bytecode_path]

        if not self.benign_input:
            # Tell the parser to try as hard as it can to generate
            # output files.
            parser_cmd.append("-resilient")

        parser_cmd.extend(self.parser_sink_types_cmd)
        parser_cmd.extend(args)

        return parser_cmd


    def critical_bytes_pass(self, seed_file: Optional[str] = None) -> Optional[str]:
        """Computes the critical bytes

        If seed_file is not None, we get a new *ForAnalysis object for that
        seed_file, otherwise we use the one passed in the constructor.

        You can use this functionality to compute critical bytes for
        different seed files easily.

        Returns the path to the critical bytes file if everything went well, None
        if critical bytes is disabled for this app, and an exception will be
        raised if something goes wrong.
        """
        logger = ac2_logging.logger("runner")
        if self.info.disable_critical_bytes:
            logger.warning("Not running dfsan critical bytes pass, app has disabled it")
            return None

        logger.debug("Run dfsan critical bytes pass")

        cur_info = self.info.for_seed_file(seed_file) if seed_file else self.info

        runtime_trace_file = self._get_runtime_trace_filename("cb", cur_info)

        if not self.run(runtime_trace_file, _info=cur_info):
            logger.error("Couldn't run program, can't compute critical bytes")
            raise RuntimeError("Couldn't run program, can't compute critical bytes")

        # now parse the trace file to compute the critical bytes
        cb_file = get_critical_bytes_file_path(cur_info, local=False)
        parser_cmd = self.get_parser_cmd(runtime_trace_file, "-cbNew",
                                         "-output=%s" % cb_file)

        logger.debug("Running parser to compute critical bytes: '%s'",
                     " ".join(parser_cmd))

        with _ParserTimer("dfsan_parse (critical bytes)", logger):
            result = self.app_runner.run_command_in_instance(parser_cmd,
                                                             cur_info.inst)
        if result.ret != 0:
            logger.error("Couldn't parse trace file %s, can't compute "
                         "critical bytes: %d\nstdout: %r\nstderr: %r",
                         runtime_trace_file, result.ret, result.stdout,
                         result.stderr)
            if not os.getenv('DONT_REMOVE_FILES'):
                self._remove_local_trace("cb", cur_info)
            raise RuntimeError("Couldn't parse trace file to compute critical bytes")

        self._save_params('cbs', parser_cmd, cur_info)
        if not os.getenv('DONT_REMOVE_FILES'):
            local_trace_file = self._get_local_trace_filename("cb", cur_info)
            os.remove(local_trace_file)

        local_cb_file = get_critical_bytes_file_path(cur_info)

        logger.debug("Critical bytes computed to %s", local_cb_file)

        return local_cb_file


    def calcs_pass(self,
                   use_critical_bytes: bool=True,
                   save_params: bool=True,
                   seed_file: Optional[str] = None,
                   extra_options: Optional[List[str]] = None,
                  ) -> Optional[str]:
        """Computes the symbolic expressions for sinks and constraints

        - If save_params is True, we save the commands we use to generate
          the calcs file to a json file in the default analysis folder
          (see _save_params for details). In this case the trace file
          use to generate the calcs file is also preserved. If save_params
          is False, the trace file will be removed.
        - If use_critical_bytes is True, we run critical bytes and use
          the information generated. Otherwise, we just assume all bytes
          are necessary
        - If seed_file is not None, we get a new *ForAnalysis object for that
          seed_file, otherwise we use the one passed in the constructor.

        Returns the path to the calcs file, or None if something goes wrong.
        """
        logger = ac2_logging.logger("runner")
        logger.debug("Run dfsan calcs pass")

        if not use_critical_bytes or self.info.disable_critical_bytes:
            cbs_options: List[str] = []
        else:
            parsed_cbs = self._parse_critical_bytes()
            if parsed_cbs is None:
                return None

            cbs_options = [parsed_cbs]

        # We parse the critical bytes *before* resolving the seed-specific info
        # so the critical bytes file path is based on the original info.
        cur_info = self.info.for_seed_file(seed_file) if seed_file else self.info

        dfsan_options = cbs_options + self.calcs_dfsan_options + list(extra_options or [])

        runtime_trace_file = self._get_runtime_trace_filename("calcs", cur_info)

        if not self.run(runtime_trace_file, options=dfsan_options, _info=cur_info):
            logger.error("Couldn't run program, can't do calcs pass")
            return None

        # now parse the trace file to compute the symbolic expressions
        calcs_filename = get_calcs_file_path(cur_info, local=False)
        extra_parser_args = []
        if LoopAccessSink in self.sink_types:
            extra_parser_args.append("-do-loops")
        if self.sink_function_filter:
            extra_parser_args.append(
                f"--sink-function-filter={self.sink_function_filter}")
        # Experiment hook: extra dfsan_parse flags, e.g. DFSAN_PARSE_EXTRA_ARGS=-fp
        extra_parser_args += os.getenv('DFSAN_PARSE_EXTRA_ARGS', '').split()
        # DFSAN_CALCS_GZIP=1: the parser writes gzip (a .gz name asks for
        # it) and the file is renamed back, so it keeps its .calcs name.
        gzip_calcs = os.getenv('DFSAN_CALCS_GZIP') == '1'
        parser_out = calcs_filename + '.gz' if gzip_calcs else calcs_filename
        parser_cmd = self.get_parser_cmd(runtime_trace_file,
                                         "-scev",
                                         "-branches",
                                         *extra_parser_args,
                                         "-output=%s" % parser_out)

        logger.debug("Running parser for calcs pass: '%s'",
                     " ".join(parser_cmd))

        # DFSAN_PARSE_TIMEOUT_S bounds a single dfsan_parse: pathological
        # inputs (AFL-mutated interpreter scripts, first seen on lil) can
        # hang the SCEV walk for hours.  A timed-out parse fails this pass
        # like any other parse failure; the FATAL line below is a
        # deterministic-abort signature the orchestrator may excuse.
        parse_timeout = os.getenv('DFSAN_PARSE_TIMEOUT_S')
        if parse_timeout:
            parser_cmd = ['timeout', '-k', '30', parse_timeout] + parser_cmd
        # DFSAN_PARSE_MEM_MB bounds the parser's address space the same
        # way: pathological inputs can balloon dfsan_parse's memory faster
        # than any time bound trips (lil S5: SIGKILLed by the cgroup at
        # 134s, taking the whole driver down).  Under prlimit the parser
        # dies alone with bad_alloc instead.
        parse_mem_mb = PARSE_MEM_MB if int(PARSE_MEM_MB or 0) > 0 else None
        if parse_mem_mb:
            parser_cmd = ['prlimit', '--as=%d' % (int(parse_mem_mb) << 20)
                          ] + parser_cmd

        seed_label = os.path.basename(cur_info.seed_file)
        with _ParserTimer(f"dfsan_parse (calcs) [{seed_label}]", logger):
            result = self.app_runner.run_command_in_instance(parser_cmd,
                                                             cur_info.inst)
        if gzip_calcs:
            # A killed parse can leave a partial .gz; never keep that name,
            # seed listings would take it for a seed.
            tidy = (['mv', '-f', parser_out, calcs_filename]
                    if result.ret == 0 else ['rm', '-f', parser_out])
            tidied = self.app_runner.run_command_in_instance(tidy,
                                                             cur_info.inst)
            if result.ret == 0 and tidied.ret != 0:
                logger.error("Couldn't rename %s to %s: %r", parser_out,
                             calcs_filename, tidied.stderr)
                return None
        if result.ret != 0:
            signature = parse_failure_signature(result.ret, result.stderr,
                                                parse_timeout, parse_mem_mb)
            if signature:
                logger.error("%s on %s", signature, runtime_trace_file)
                self.bounded_seeds.add(os.path.abspath(cur_info.seed_file))
            logger.error("Couldn't parse trace file %s, can't generate "
                         "calcs file: exit code: %d\nstdout: %r\nstderr: %r",
                         runtime_trace_file, result.ret, result.stdout,
                         result.stderr)
            # A failed parse must not leave its 1 GB trace behind.
            if not os.getenv('DONT_REMOVE_FILES'):
                self._remove_local_trace("calcs", cur_info)
            return None

        # self._save_params('calcs', parser_cmd, cur_info)

        if not save_params and not os.getenv('DONT_REMOVE_FILES'):
            local_trace_file = self._get_local_trace_filename("calcs", cur_info)
            os.remove(local_trace_file)

        local_calcs_filename = get_calcs_file_path(cur_info)

        logger.debug("Calcs pass output saved to %s", local_calcs_filename)
        return local_calcs_filename


    def run(self, trace_fn, options=None, _info=None):
        #type: (str, Optional[List[str]], Optional[ts.AppInfoForAnalysisTy]) -> bool
        """Runs program with DFSAN instrumentation

        Options is a list with additional DFSAN_OPTIONS to pass to the program,
        e.g
            ['critical_bytes="16-23;49-52;310-311"', 'strict_data_dependencies=0']
        We internally set the trace_filename DFSAN_OPTION so don't pass that in.

        _info overrides self.info for this call; used internally to avoid
        mutating shared state when running concurrently for different seeds.

        Returns False if something goes wrong.
        """
        logger = ac2_logging.logger("runner")
        info = _info if _info is not None else self.info

        logger.debug("Using tracefile %s", trace_fn)

        # Make sure the seed file is available for the program we're running.
        # In the local case this is a no-op, but for other cases this is crucial.
        seed_file = stage_file(self.app_runner, info.seed_file,
                               '.dfsan_initial')
        logger.debug("Using staged seed file %s (original one was %s)", seed_file,
                    info.seed_file)

        env_vars = get_env_vars(info)
        dfsan_options = []          #type: List[str]
        if 'DFSAN_OPTIONS' in env_vars:
            dfsan_options += env_vars['DFSAN_OPTIONS'].split(',')

        if options:
            dfsan_options += options

        dfsan_options.append("trace_filename=%s" % trace_fn)
        if os.environ.get('COMFORT_MAX_ALLOC_MB', '256') != '0' and not any(o.startswith('max_allocation_size_mb=') for o in dfsan_options):
            dfsan_options.append('max_allocation_size_mb=' + os.environ.get('COMFORT_MAX_ALLOC_MB', '256'))   # per-allocation cap in the DFSan allocator (2026-11-12: one hiredis input used 2.8 GB in the measurement binary, the container was OOM-killed); COMFORT_MAX_ALLOC_MB=0 turns it off

        # A request above the cap (or above DFSan's own 1 TB ceiling) returns NULL, as malloc does in
        # a native build, instead of ending the process (2026-11-20: 43% of the hiredis AFL++ corpus
        # died this way in the measurement binary, and about 10% of DIODE's reruns).
        if not any(o.startswith('allocator_may_return_null=') for o in dfsan_options):
            dfsan_options.append('allocator_may_return_null=1')

        # Paraonia. Check we don't have duplicate dfsan options
        option_keys = [option.split("=")[0] for option in dfsan_options]
        if len(option_keys) != len(set(option_keys)):
            raise Exception("Found duplicate DFSAN_OPTIONS set, this may cause "
                            "bad things to happen: %s" % dfsan_options)

        push_env_vars(info, {'DFSAN_OPTIONS': ",".join(dfsan_options)})

        result = self.app_runner.run_app(info, seed_file)
        if result.ret != 0:
            logger.warning("App failed to run. Exit code %s\nstdout: %r\nstderr: %r",
                           result.ret, result.stdout, result.stderr)

        reset_env_vars(info)
        self.app_runner.clear_temp_file(seed_file)

        # dfsan_parse needs ~20x the trace size in memory; a script that
        # loops until the timeout leaves gigabytes of one loop repeating.
        try:
            trace_bytes = os.path.getsize(trace_fn)
        except OSError:
            trace_bytes = 0
        if TRACE_MAX_BYTES and trace_bytes > TRACE_MAX_BYTES:
            self.bounded_seeds.add(os.path.abspath(info.seed_file))
            logger.warning("Trace %s is %d MB, over DFSAN_TRACE_MAX_MB=%d; "
                           "discarding it", trace_fn, trace_bytes >> 20,
                           TRACE_MAX_BYTES >> 20)
            if not os.getenv('DONT_REMOVE_FILES'):
                try:
                    os.remove(trace_fn)
                except OSError:
                    pass
            return False

        return True


    def _open_json(self, fn):
        #type: (str) -> Dict[str, Any]
        logger = ac2_logging.logger("runner")

        try:
            with open_maybe_gzip(fn) as json_file:
                contents = json.load(json_file)
        except Exception:
            logger.exception("Couldn't load json file '%s'", fn)
            raise

        return cast(Dict[str, Any], contents)


    def _save_json(self, fn, contents):
        #type: (str, Dict[str, Any]) -> None
        logger = ac2_logging.logger("runner")

        try:
            with open(fn, "w") as json_file:
                json.dump(contents, json_file, indent=2)
        except Exception:
            logger.exception("Couldn't save json file '%s'", fn)
            raise


    def _save_params(self, mode, parser_cmd, info=None):
        #type: (Literal["cbs", "calcs"], List[str], Optional[ts.AppInfoForAnalysisTy]) -> None
        params_fn = get_local_file_for_experiment(info if info is not None else self.info, 'dfsan_params')

        if os.path.exists(params_fn):
            params_json = self._open_json(params_fn)
        else:
            params_json = {}

        # We save the command as a list for easier parsing and manipulation
        # on the other end.
        params = {'parser_cmd': parser_cmd,
                  'bytecode_path': self.bytecode_path,
                 } #type: DFSanParamsEntry

        params_json.update({mode: params})

        self._save_json(params_fn, params_json)

    def _parse_critical_bytes(self):
        #type: () -> Optional[str]
        """Parses the critical bytes file

        Returns the string to use in DFSAN_OPTIONS when running
        the target program to use those critical bytes.

        If something goes wrong, None is returned.
        """
        logger = ac2_logging.logger("runner")

        cb_file = get_critical_bytes_file_path(self.info)

        logger.debug("Parsing critical bytes file '%s'", cb_file)

        cbs_json = self._open_json(cb_file)
        if not cbs_json:
            logger.error("Couldn't read critical bytes file %s", cb_file)
            return None

        if 'cmd_line' not in cbs_json:
            logger.error("Invalid critical bytes file found: %s", cb_file)
            return None

        cmd_line = cast(str, cbs_json['cmd_line'])

        return cmd_line


    def _get_trace_filename_for_folder(self,
                                       which: Literal['cb', 'calcs'],
                                       folder: str,
                                       info: Optional[ts.AppInfoForAnalysisTy] = None,
                                      ) -> str:
        """Returns the full path to the trace file inside the passed folder"""
        base_name = (info if info is not None else self.info).analysis_file_prefix
        trace_filename = os.path.join(folder, f"{base_name}.dfsan_log_{which}.pb")

        return trace_filename


    def _get_runtime_trace_filename(self, which: Literal['cb', 'calcs'],
                                    info: Optional[ts.AppInfoForAnalysisTy] = None) -> str:
        """Figure out the name of the trace file to use at runtime"""
        cur_info = info if info is not None else self.info
        return self._get_trace_filename_for_folder(which,
                                                   cur_info.get_runtime_analysis_folder(),
                                                   cur_info)


    def _remove_local_trace(self, which: Literal['cb', 'calcs'],
                            info: Optional[ts.AppInfoForAnalysisTy] = None) -> None:
        """Delete the local trace file if it exists"""
        try:
            os.remove(self._get_local_trace_filename(which, info))
        except FileNotFoundError:
            pass

    def _get_local_trace_filename(self, which: Literal['cb', 'calcs'],
                                  info: Optional[ts.AppInfoForAnalysisTy] = None) -> str:
        """Figure out the name of the trace file to use at parse time"""
        cur_info = info if info is not None else self.info
        return self._get_trace_filename_for_folder(which,
                                                   cur_info.get_local_analysis_folder(),
                                                   cur_info)


def test_dfsan_local():
    #type: () -> int
    # Test code that should trigger mypy to do type checking
    from util.app_info.app_info_util import get_app_info
    from util.app_info.app_info import add_standard_analysis
    import shutil

    test_logger = ac2_logging.logger("dfsan_runner")

    test_info = get_app_info('memcpy_overflow_info', {}, test_logger)
    test_info = add_standard_analysis(test_info, 'seed.jpg')

    app_runner = get_app_runner(test_info)
    app_runner.prepare()

    runner = DFSanRunner(test_info, [MemtransferSink])
    # Now call as many runner functions as we can
    runner.set_benign_input(True)
    assert runner.critical_bytes_pass()
    assert runner.calcs_pass() is not None

    shutil.copy(test_info.seed_file, "/tmp/boo.jpg")
    cb_file = runner.critical_bytes_pass(seed_file="/tmp/dfsan_runner_test.jpg")
    assert cb_file is not None
    calcs_file = runner.calcs_pass(seed_file="/tmp/dfsan_runner_test.jpg",
                                   save_params=False)
    assert calcs_file is not None
    os.remove(calcs_file)
    os.remove(cb_file)
    os.remove("/tmp/dfsan_runner_test.jpg")

    # The following are being given random arguments
    runner.set_parser('my_parser')
    runner.get_parser_cmd("/tmp/trace.pb", "-blah")

    return 0


def test_dfsan_ossfuzz() -> int:
    from util.app_info.app_info_util import get_app_info
    from util.app_info.app_info import add_standard_analysis

    test_logger = ac2_logging.logger("dfsan_runner")

    test_info = get_app_info("ossfuzz_inject_toy_info", {}, test_logger)
    assert test_info

    test_info = add_standard_analysis(test_info, "/path/to/app/base/analysis/seed.jpg")

    app_runner = get_app_runner(test_info)
    app_runner.prepare()

    runner = DFSanRunner(test_info, [MemtransferSink])
    assert runner.critical_bytes_pass()
    assert runner.calcs_pass()

    return 0


if __name__ == "__main__":
    sys.exit(test_dfsan_local())
    #sys.exit(test_dfsan_ossfuzz())
