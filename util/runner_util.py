#!/usr/bin/env python
"""Util functions for running programs"""

import os
import errno
import random
import datetime as dt
import collections.abc as abc
import platform
from contextlib import suppress
import shutil
from time import sleep

from typing import (
    Callable, Type, List, Union, Iterable, Any, Optional, Dict,
    NamedTuple, Tuple, TYPE_CHECKING, MutableMapping,
)

import attr
import resource
import subprocess

import ac2_logging

from util.app_info.app_info_util import (
    AppInfo,
    ServerInfo,
    ServerInfoForAnalysis,
)
from util.utils import (
    decode,
    to_bytes,
    RunnerChooser
)
from util.sinks import Sink
import util.types as ts

if TYPE_CHECKING:
    from util.app_runner.common import ProcListener


@attr.s(auto_attribs=True)
class RunResult:
    ret: int
    stdout: bytes = attr.ib(converter=to_bytes)
    stderr: bytes = attr.ib(converter=to_bytes)
    # True when soft_timeout fired; the DFSan runtime exits 0 on SIGTERM.
    timed_out: bool = False


# Represents a process running in the background in firmadyne
FirmadyneBgProc = NamedTuple('FirmadyneBgProc',
                             [('pid', int)])


def cmd_lst_from_info(info: ts.LocallyBuildableInfoForAnalysisTy,
                      param: Optional[str],
                     ) -> List[str]:
    """Builds the command to run the passed app

    param represents the input file that will be passed to the
    program in the command line. If info is a ServerInfo then
    you can pass None since for servers, the input file is passed
    to the client (see client_cmd_from_info below).

    Returns the command to run as a list.
    """
    cmd_lst = [info.app_path]

    # app_params may be a plain string or a function which gets an
    # AppInfo/ServerInfo object and gives us back the real
    # app_params
    if callable(info.app_params):
        app_params = info.app_params(info)
    else:
        app_params = info.app_params

    # python gets mad if you do
    # > 'blah' % ''
    if param:
        cmd_params = app_params % param
    else:
        cmd_params = app_params

    cmd_params_list = cmd_params.split()
    cmd_lst.extend(cmd_params_list)
    return cmd_lst


def client_cmd_from_info(info: ServerInfoForAnalysis,
                         param: str,
                        ) -> List[str]:
    """Builds the command to run the client for the passed server app"""
    if not isinstance(info, ServerInfo):
        raise ValueError("Cannot get client command for non-server app %r" % info)

    run_as_root = info.run_as_root
    if run_as_root:
        client_cmd = ["sudo", info.client_path]
    else:
        client_cmd = [info.client_path]

    params = info.client_params % param
    params_list = params.split()
    client_cmd.extend(params_list)

    return client_cmd


# 2026-11-09 (json-h deep nesting): a DFSan-instrumented frame is large enough that ~250 levels of recursion
# overflow the default 8 MB stack; the harness dies with SIGSEGV before the llvm-cov profile is flushed and the
# seed measures as zero coverage (the llvm-cov-only build takes the same input fine). Raise the soft stack limit
# to 256 MB (within the hard limit); unlimited would break the sanitizer's shadow mapping.
STACK_BYTES = 256 * 1024 * 1024


def _no_core_dumps():
    #type: () -> None
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
        want = STACK_BYTES if hard == resource.RLIM_INFINITY else min(STACK_BYTES, hard)
        if soft != resource.RLIM_INFINITY and soft < want:
            resource.setrlimit(resource.RLIMIT_STACK, (want, hard))
    except (ValueError, OSError):
        pass


def do_popen(cmd, **kwargs):
    #type: (List[str], **Any) -> subprocess.Popen[bytes]
    """
    Makes sure that cmd is always passed as a list, and formats it
    correctly as a string/list based on the shell kwarg

    See subprocess docs for details on this madness
    """
    # If running with sudo this allows us to kill the program ourselves.
    # sudo by default will block signals from the same process group
    # so doing
    # p = do_open('sudo ...')
    # sudo kill p.pid
    # doesn't work. Note that doing kill -9 will kill the sudo process
    # but not the child one.
    # See the stack overflow question:
    # https://stackoverflow.com/q/48029094
    # And the answer that explains what's going on:
    # https://stackoverflow.com/a/54625826
    # XXX ---------------------------------------------------------------------
    # XXX Setting `start_new_session` to `True` breaks interaction with ossfuzz
    # XXX As a workaround, set only when `cmd[0] == "sudo"`.
    # XXX Otherwise, if explicitly set in `kwargs`, just leave it as is.
    # XXX ---------------------------------------------------------------------
    if 'start_new_session' not in kwargs:
        # Assume `sudo` is passed as is, without any preceding paths
        # (such as `/usr/bin/sudo`).
        kwargs['start_new_session'] = cmd[0] == "sudo"

    # Children must not dump core: one dfsan_parse abort writes a 5 GB core.
    kwargs.setdefault('preexec_fn', _no_core_dumps)

    if kwargs.get('shell', False):
        # If running in shell cmd needs to be a string, not a list
        return subprocess.Popen(' '.join(cmd), **kwargs)

    return subprocess.Popen(cmd, **kwargs)


def execute_command_str(cmd, #type: List[str]
                        env=None, #type: Optional[MutableMapping[str, str]]
                        soft_timeout=None, #type: Optional[int]
                        hard_timeout=None, #type: Optional[int]
                        run_from=None, #type: Optional[str]
                        shell=False, #type: bool
                        quiet=False #type: bool
                       ):
    #type: (...) -> RunResult
    """Executes the passed command and waits until it finishes

    cmd is a list of strings with the command to execute, e.g
    ["ls", "/usr/bin"]

    env is a dictionary that defines the environment variables for the new
    process. if None is passed, the current process' environment will be
    inherited (see subprocess.Popen docs for more details).

    if soft_timeout is not None, the process will be sent a SIGTERM
    after that many seconds have elapsed. If hard_timeout is also not None,
    the process will be sent a SIGKILL after that many additional seconds
    have elapsed. If you only pass soft_timeout, then we will wait for as long
    as needed until the process cleans up after the SIGTERM. If you don't
    pass soft_timeout, hard_timeout will have no effect.

    If run_from is not None, it should be a path to a folder where
    we should run the app in (see cwd parameter to subprocess.Popen)

    If quiet is true, we don't log stdout or stderr of the process -- this
    makes very verbose output processes take up less log space. Also we don't
    print env as debug. This can also be *incredibly* verbose

    Returns a tuple of exit code, stderr, and stdout of the command.
    The exit code has this convention in unix:
    - 0 if all went well
    - negative number if it was killed by a signal (this would happen
      if the timeout hit)
    - 139 or -11 on a segfault
    - other positive values if the program exited with an error.
    """
    logger = ac2_logging.logger("runner_util")

    if not quiet:
        logger.trace("Running '%s'", " ".join(cmd))

        if env:
            logger.trace('Using custon ENV: [%s]', env)

    start = dt.datetime.now()

    # Can't use subprocess.run() because it only supports hard_timeout.
    proc = do_popen(cmd,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=env, cwd=run_from, shell=shell)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=soft_timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=hard_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()

    end = dt.datetime.now()
    result = proc.returncode #type: int

    if not quiet:
        if stdout:
            logger.trace('stdout:\n%s', decode(stdout))
        if stderr:
            logger.trace('stderr:\n%s', decode(stderr))

        logger.trace("Program finished in %d seconds. Exit code %d",
                     (end - start).seconds, result)

    return RunResult(result, stdout, stderr, timed_out=timed_out)


def start_xvfb():
    #type: () -> Tuple[subprocess.Popen, str]
    """Starts the xvfb server.

    Returns a tuple:
    - the subprocess handle to the xvfb server
    - the DISPLAY string to use to connect to it
    """
    logger = ac2_logging.logger("runner_util")
    while True:
        # Find a free DISPLAY. This is racy if you're trying to
        # start a bunch of these at the same time, but we probably
        # won't be doing that.
        port = random.randint(1, 10000)
        if not os.path.exists("/tmp.X%d-lock" % port):
            break

    display_port = ':%d' % port
    logger.trace("Running Xvfb on port %s", display_port)
    xvfb = do_popen(['Xvfb', display_port, '-screen', '1', '1920x1200x24',],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    display = '%s.1' % display_port
    return (xvfb, display)


def stop_xvfb(xvfb):
    #type: (subprocess.Popen) -> None
    """Stops the passed xvfb server

    xvfb is the subprocess object returned by start_xvfb
    """
    xvfb.terminate()
    xvfb.wait()


def get_runner(info: ts.AppInfoForAnalysisTy,
               sink_types: Union[Type[Sink], Iterable[Type[Sink]]],
               app_runner: Optional[ts.AppRunner] = None
              ) -> ts.RunnerTy:
    """Returns a runner object for the passed app_info object

    sink_types can either be a single Sink class or an iterator of Sink classes.
    """
    # Import only the chosen runner; the other need not be installed.
    runner_cls: Type[ts.RunnerTy]
    if not RunnerChooser.using_dfsan():
        raise RuntimeError("only the DFSan runner is available in this build")
    from util.dfsan_runner import DFSanRunner as runner_cls
    if not isinstance(sink_types, abc.Iterable):
        sink_types = (sink_types, )
    return runner_cls(info, sink_types, app_runner)


def get_no_aslr_cmd(cmd):
    #type: (List[str]) -> List[str]
    """Modify cmd so it runs with ASLR turned off

    We do this by using setarch to run the progrm. This function is
    meant to be passed as a wrapper to runner_util:run_app

    Note that this won't work with setuid binaries
    """
    # setarch requires us to tell it which architecture we want to
    # run the binary for, even though we don't care.
    # XXX: Verify that platform.machine() is always the same as uname -m
    arch = platform.machine()
    return ["setarch", arch, "-R"] + cmd


def get_strace_cmd(cmd):
    #type: (List[str]) -> List[str]
    """Modify passed command so strace runs it

    We pass -f so we follow forks
    """
    return ["strace", "-f"] + cmd


def start_port_listener(run_listener: Callable[[int], subprocess.Popen],
                        start_port: int,
                        proc_name: str
                       ) -> Tuple['ProcListener', int]:
    """Run a command which listens on a port

    If start_port is occupied, this will retry until it finds a free port.
    Note it determines that the port is occupied via stderr -- to extend
    this to support multiple stderr messages, pass in the check instead
    of assuming it here

    If there is any preamble your command needs, make sure to do it first

    - run_listener: A function which takes the port as its argument
      and tries to run the command
    - start_port: first port to try
    - proc_name: name of the process for logging purposes

    Returns a listener for the started process and the port number the process
    is listening at
    """
    from util.app_runner.common import ProcListener

    logger = ac2_logging.logger("runner_util")

    port = start_port
    while True:
        if port > start_port + 1000:
            logger.error("Tried too many ports, couldn't find any between "
                         "%d and %d, giving up",
                         start_port, port)
            raise Exception("Failed to start %s" % proc_name)

        logger.trace("Trying to start %s on port %s", proc_name, port)
        handle = run_listener(port)

        # This is an arbitrary number: we're hoping that once these number
        # of seconds have elapsed the program will have had a chance to
        # start up and error out. If that's not the case then we're
        # in foobar land.
        sleep(5)

        if handle.poll() is None:
            return (ProcListener(handle), port)

        # Check if failed because another process is already on our port
        assert handle.stderr is not None #mypy is dumb
        stderr = handle.stderr.read().decode()

        logger.trace("Listening to %d failed, checking what happened", port)

        if "address already in use" in stderr.lower():
            logger.trace("Port %d already taken, trying next one", port)
            port += 1
            continue

        logger.error("Unknown %s error:\n%s", proc_name, stderr)

        raise Exception("Failed to start %s" % proc_name)


def get_command_output(command, use_shell=False):
    #type: (List[str], bool) -> Optional[bytes]
    """Runs '<command>' and returns the output

    If the command fails None is returned
    """
    logger = ac2_logging.logger("runner_util")
    try:
        p = execute_command_str(command, shell=use_shell, quiet=True)
    except Exception:
        logger.exception("Couldn't run command %s", command)
        return None

    if p.ret != 0:
        logger.error("Couldn't run command %s: %s", command, decode(p.stderr))
        return None

    return p.stdout


def delete_file(filename: str) -> None:
    """Tries to delete the passed filename

    If the file doesn't exist no error is emited. If removing
    fails for any other reason, an exception will be raised.

    Taken from: https://stackoverflow.com/a/10840586
    """
    with suppress(FileNotFoundError):
        os.remove(filename)


def delete_folder(folder: str) -> None:
    """Delete the passed folder

    If it doesn't exist, we don't raise
    """
    with suppress(FileNotFoundError):
        shutil.rmtree(folder)


def apply_env_to_command(cmd: List[str],
                         env: Optional[MutableMapping[str, str]] = None,
                        ) -> str:
    """Convert env dict to be part of the command line

    Like:
        ENV_VAR1=blah ENV_VAR2=bleh cmd

    In firmadyne we don't have another way to set environment variables
    for the command.
    """
    cmd_to_run = ''
    if env is not None:
        cmd_to_run += ' '.join("%s=%s" % (k, v) for (k, v) in env.items()) + ' '
    cmd_to_run += " ".join(cmd)

    return cmd_to_run
