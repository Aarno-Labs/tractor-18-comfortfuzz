#!/usr/bin/env python
"""Defines an application runner to run apps locally"""

import os
from time import sleep
from contextlib import contextmanager

from typing import (
    Any, Tuple, Optional, Callable, List, cast, MutableMapping,
    Union, TYPE_CHECKING, Iterator,
)
import subprocess

from fabric import Connection

import ac2_logging

from util.app_runner.common import (
    ProcListener,
)
from util.app_info.app_info import get_info_copy
from util.app_info.app_info_util import (
    AppInfo,
    ServerInfo,
    DeviceInfo,
    OSSFuzzInfo,
)
from util.app_info.env_vars_util import get_env_vars
from util.runner_util import (
    RunResult,
    execute_command_str,
    do_popen,
    cmd_lst_from_info,
    client_cmd_from_info,
    start_xvfb,
    stop_xvfb,
    get_command_output,
)
from util.remote_util import TunnelDirection
from util.utils import decode
import util.generics as gs
import util.types as ts

from comfortutils.testapp import (
    DEFAULT_APP_INSTANCE,
    AppInstance,
    BuildableTestApp,
    get_test_app,
)

if TYPE_CHECKING:
    from util.remote_util import (
        RemoteInfo,
        RunRemoteServer,
    )


class LocalAppRunner(ts.AppRunner):
    """Allows you to run apps on the local machine"""

    def __init__(self, info):
        #type: (ts.AppInfoTy) -> None
        if isinstance(info, (DeviceInfo, OSSFuzzInfo)):
            raise NotImplementedError("Unsupported AppInfo object: %s" % type(info))

        # mypy is so f*ing stupid. It looks like it considers the error
        # path where we raise a ValueError a valid terminating path for this
        # function, and so in other methods (like prepare and is_prepared) it decides
        # that self.app is a TestApp and not a BuildableTestApp and complains.
        self.app = cast(BuildableTestApp, get_test_app(info))
        if not isinstance(self.app, BuildableTestApp):
            raise RuntimeError("Got non-buildable app of type %s for app info %s" %
                               (type(self.app), info.app_name))

        self.temp_files = []                #type: List[str]


    def is_local(self):
        #type: () -> bool
        return True


    def prepare(self) -> None:
        """Prepares the associated app to be run

        For local case, this means make sure the app's default instance
        is built.

        It first checks if the app is not built already. If it is, it will do nothing.
        This is important because if you blindly call 'bear make' and make
        had no work to do, then the compilation database will be empty.
        """
        logger = ac2_logging.logger("app_runner_local")

        # Check if that app is already built. If not, build it.
        if self.app.has_default_instance_built():
            logger.debug("App is already built, done.")
            return

        inst = self.app.get_default_instance()

        logger.debug("Building default instance...")
        if inst.build(quiet=True, do_compilation_database=True) != 0:
            raise RuntimeError("Couldn't build target app in %s", inst.inst_dir)

        logger.debug("All done.")


    def is_prepared(self) -> bool:
        """Checks if prepare has been called"""
        return self.app.has_default_instance_built()


    def nuke(self) -> bool:
        """Undoes what prepare does"""
        logger = ac2_logging.logger("app_runner_local")
        for instance in [DEFAULT_APP_INSTANCE, BuildableTestApp.GLLVM_APP]:
            logger.debug("Nuking %s instance", instance)

            if not self.app.has_instance(instance):
                logger.debug("%s instance doesn't exist, skipping", instance)
                continue

            self.app.remove_instance(instance)

        return True


    def run_command(self,
                    cmd: List[str] ,
                    env: Optional[MutableMapping[str, str]] = None,
                    run_from: Optional[str] = None,
                    quiet: bool = False,
                   ) -> RunResult:
        """Runs the passed command

        See execute_command_str for all the details.
        """
        return execute_command_str(cmd=cmd, env=env, run_from=run_from, quiet=quiet)


    def get_command_output(self, command):
        #type: (List[str]) -> Optional[bytes]
        """Runs '<command>' and returns the output

        If the command fails None is returned.
        """
        # We don't expose the use_shell flag because in the remote case the
        # shell is always used so do the same locally.
        return get_command_output(command, use_shell=True)


    def run_native_command(self,
                           cmd,                     #type: List[str]
                           env=None,                #type: Optional[MutableMapping[str, str]]
                           run_from=None,           #type: Optional[str]
                          ):
        #type: (...) -> RunResult
        """Runs a native command

        In other AppRunners, like firmadyne, this is different than
        run_command because there's an emulated image and a host.
        run_command runs inside the emulated image, run_native_command
        runs in the host.

        For this AppRunner there is only a host so this is the same
        as run_command.
        """
        return self.run_command(cmd, env, run_from)


    def run_command_in_background(self,
                                  cmd,            #type: List[str]
                                  env=None,       #type: Optional[MutableMapping[str, str]]
                                  run_from=None,  #type: Optional[str]
                                 ):
        #type: (...) -> ts.BackgroundProc
        """Runs a command in the background

        ie. this returns after spawning the command instead of
        blocking until it finishes
        """
        # Note that this is a bit different from the SSH case: there
        # we always use a shell, whereas here we never use one. The reason
        # for that is using a shell makes getting the PID of the background
        # process very convoluted.
        return do_popen(cmd, bufsize=0, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        env=env, cwd=run_from)


    def background_command_done(self):
        #type: () -> None
        """Call when a backgorund program is done.

        NoOp since we don't keep any state from run_command_in_background.
        Do not call after run_native_command_in_bg
        """
        pass


    def run_native_command_in_bg(self,
                                 cmd,            #type: List[str]
                                 env=None,       #type: Optional[MutableMapping[str, str]]
                                 run_from=None,  #type: Optional[str]
                                ):
        #type: (...) -> ts.BackgroundProc
        """Runs a native command in the background

        ie. this returns after spawning the command instead of
        blocking until it finishes

        In other AppRunners, like firmadyne, this is different than
        run_command_in_background because there's an emulated image and a
        host. run_command_in_background runs inside the emulated image,
        run_native_command_in_bg runs in the host.

        For this AppRunner there is only a host so the two functions are
        the same
        """
        return self.run_command_in_background(cmd, env, run_from)


    def run_command_in_instance(self,
                                cmd: List[str],
                                inst: AppInstance,
                                env: Optional[MutableMapping[str, str]] = None,
                                run_from: Optional[str] = None,
                                quiet: bool = False,
                               ) -> RunResult:
        """Runs the passed command in the passed instance.

        For the local case this is no different than running a command.
        """
        return self.run_command(cmd, env, run_from, quiet)


    def _run_app_setup(self, app_setup):
        #type: (Optional[ts.SetupCleanupFn]) -> bool
        """Runs the passed app setup

        app_setup can be:
        - a callable object
        - a list of strings with the setup command.

        Since setup is an optional attribute in AppInfos, this will return True
        if app_setup is None.

        Otherwise it will return True/False depending on whether setup
        succeeded or not
        """
        logger = ac2_logging.logger("app_runner_local")
        if app_setup is None:
            return True

        if callable(app_setup):
            logger.info("Calling app_setup function %s", app_setup)
            return app_setup(setup=True)

        logger.debug("Running %d app_setup commands", len(app_setup))
        for cmd in app_setup:
            logger.debug("Running app setup command: '%s'", cmd)
            # Stop executing commands as soon as one fails
            if execute_command_str(cmd.split()).ret != 0:
                logger.error("App setup command failed: '%s'", cmd)
                return False

        return True


    def run_app_preamble(self,
                         info: ts.AppInfoForAnalysisTy,
                         param: Optional[str],
                        ) -> Optional[ts.PreambleDict]:
        """Util function to do all the things we need to do before running an app

        It returns a dict with different fields depending on whether the passed
        app info object is an AppInfo or a ServerInfo.

        Also depending on the type of app info object you pass, param (a string
        to perform string expansion with) will apply to the app itself or to the
        client.

        If param is None and info is a ServerInfo object, then the returned client_cmd
        will be None. Use this if you're doing things more manually (e.g. running a
        different client instead of the standard one).

        Common fields:
        - cmd: a list with the command to run the app
        - env: the environment to use to call the app
        - xvfb: if the app needs Xvfb, a handle to the process representing Xvfb.
          Otherwise None.  Once the app is done, make sure to call stop_xvfb()
          to clean this up.

        Server-only fields:
        - client_cmd: The command (as a list) to run the client's server.

        If something goes wrong, None is returned.
        """
        logger = ac2_logging.logger("app_runner_local")

        if not self._run_app_setup(info.app_setup):
            return None

        if isinstance(info, AppInfo):
            assert param is not None
            cmd = cmd_lst_from_info(info, param)
        elif isinstance(info, ServerInfo):
            # For server apps the parameters are for the client. We don't
            # support passing parameters to the server itself.
            cmd = cmd_lst_from_info(info, None)
            if param is None:
                client_cmd = None
            else:
                client_cmd = client_cmd_from_info(info, param)
        else:
            raise NotImplementedError("Unsupported AppInfo object: %s" % type(info))

        subprocess_environ = os.environ.copy()
        subprocess_environ.update(get_env_vars(info))

        xvfb_proc = None #type: Optional[subprocess.Popen[bytes]]
        if info.launch_xvfb:
            (xvfb_proc, display) = start_xvfb()
            subprocess_environ['DISPLAY'] = display
            logger.debug('DISPLAY=%s', subprocess_environ['DISPLAY'])

        if isinstance(info, AppInfo):
            return {
                'cmd': cmd,
                'env': subprocess_environ,
                'xvfb': xvfb_proc,
            }
        elif isinstance(info, ServerInfo):
            return {
                'cmd': cmd,
                'client_cmd': client_cmd,
                'env': subprocess_environ,
                'xvfb': xvfb_proc,
            }
        else:
            raise NotImplementedError("Unknown app info object %s" % type(info))


    def run_app_cleanup(self, app_cleanup):
        #type: (Optional[ts.SetupCleanupFn]) -> bool
        """Runs the passed app cleanup

        app_cleanup can be:
        - a callable object
        - a list of strings with the cleanup command.

        Since cleanup is an optional attribute in AppInfos, this will return True
        if app_cleanup is None.

        Otherwise it will return True/False depending on whether cleanup
        succeeded or not.
        """
        logger = ac2_logging.logger("app_runner_local")
        if app_cleanup is None:
            return True

        if callable(app_cleanup):
            logger.info("Calling app_cleanup function %s", app_cleanup)
            return app_cleanup(cleanup=True)

        logger.debug("Running %d app_cleanup commands", len(app_cleanup))
        for cmd in app_cleanup:
            logger.debug("Running app cleanup command: '%s'", cmd)
            # Stop executing commands as soon as one fails
            if execute_command_str(cmd.split()).ret != 0:
                logger.error("App cleanup command failed: '%s'", cmd)
                return False

        return True


    def run_app(self,
                info: ts.AppInfoForAnalysisTy,
                param: Optional[str],
                wrapper: Optional[Callable[[List[str]], List[str]]]=None,
                run_from: Optional[str]=None,
                should_run_client: Optional[Callable[[], bool]]=None,
               ) -> RunResult:
        """Runs the passed app with the passed parameters

        - Runs info.app_setup if needed
        - Starts xvfb if needed
        - Runs the app
        - Logs stdout, stderr, how long the app ran for and the
          return code.
        - Stops xvfb if needed
        - Runs info.app_cleanup if needed

        if wrapper is not None it is a callable that will be given
        the command we want to run (as a list) and it should return a
        modified command to run. Examples where this is useful:
        - call the app using valgrind.
        - call the app using setarch to disable ASLR.
        If you need to pass parameters into the wrapper you can use a
        functools.partial object

        If run_from is not None, it should be a path to a folder where
        we should run the app in (see cwd parameter to subprocess.Popen)

        If the app preamble fails to run, we raise an exception

        If should_run_client is not None, it should be a function
        that returns True or False for whether we want to run the
        client. This sounds weird, but we currently use it to avoid
        running the client while forcing this function to wait a little
        before trying to see if the server needs to be killed.

        Returns a tuple of exit code, stderr, and stdout of the app.
        The exit code has this convention in unix:
        - 0 if all went well
        - negative number if it was killed by a signal (this would happen
          if the timeout hit)
        - 139 or -11 on a segfault
        - other positive values if the program exited with an error.
        """
        if isinstance(info, (DeviceInfo, OSSFuzzInfo)):
            raise NotImplementedError("Unsupported AppInfo object: %s" % type(info))

        logger = ac2_logging.logger("app_runner_local")

        pre = self.run_app_preamble(info, param)
        if pre is None:
            raise Exception("App preamble failed to run")

        cmd = pre['cmd']
        env = pre['env']
        xvfb_proc = pre['xvfb']

        used_sudo = False

        if wrapper is not None:
            cmd = wrapper(cmd)

            # If we have a wrapper and the program needs to run as root
            # chances are we're gonna have to run it with sudo (e.g.
            # for things like strace which will drop the setuid bit. note that
            # for setarch sudo will still not help us)
            if info.run_as_root:
                cmd = ['sudo'] + cmd
                used_sudo = True

        use_shell = info.run_in_shell
        result: int
        stdout: bytes
        stderr: bytes
        timed_out = False

        if isinstance(info, AppInfo):
            res = execute_command_str(cmd, env,
                                      info.soft_timeout,
                                      info.hard_timeout,
                                      run_from=run_from,
                                      shell=use_shell)
            result = res.ret
            stdout = res.stdout
            stderr = res.stderr
            timed_out = res.timed_out
        elif isinstance(info, ServerInfo):
            # Note that timeouts don't apply to server apps. The process is:
            # - start the server
            # - run the client and wait for it to exit.
            # - result = kill the server (if still alive)
            logger.debug("Starting up server with command: %s", " ".join(cmd))
            logger.debug('Server using ENV: [%s]', env)

            # XXX: Should we check that the server didn't start up correctly?
            proc = do_popen(cmd, env=env, cwd=run_from,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, shell=use_shell)

            listener = ProcListener(proc)

            if should_run_client is not None:
                run_client = should_run_client()
            else:
                run_client = True

            if run_client:
                assert pre['client_cmd'] is not None
                client_cmd = pre['client_cmd']
                logger.debug("Running client %s", client_cmd)

                # XXX: There could be a race condition here where the server takes too long
                # to start and the client can't connect to it. I wonder if we should use
                # pyexpect to handle that (assuming we know that the server prints some
                # output once it's ready to go)
                # XXX: Should we complain if the client didn't run correctly?
                execute_command_str(client_cmd, run_from=run_from)

            if proc.poll() is None:
                server_wait = info.server_wait
                if server_wait is not None:
                    # Wait a bit longer and then check again
                    logger.debug("Server still alive, waiting %ss to see if it exits",
                                 server_wait)
                    sleep(server_wait)

                if proc.poll() is None:
                    logger.debug("Server still alive, killing it")
                    # If we spawned it with sudo we need to use kill to stop it.
                    if used_sudo:
                        kill_cmd = "sudo kill %d" % proc.pid
                        execute_command_str(kill_cmd.split())
                    else:
                        # XXX: Is it possible to detect that the server went crazy
                        # and we should do kill() instead? Maybe add another timeout?
                        proc.terminate()
                    proc.wait()

            stdout, stderr = listener.get_results()
            result = proc.returncode

            # XXX: Eventually we should redirect these to /dev/null in the first
            # place, but that seems like an error-prone mess, so for now this will
            # do
            if not info.run_silently:
                logger.debug('stdout:%s', decode(stdout))
                logger.debug('stderr:%s', decode(stderr))
        else:
            raise NotImplementedError("Don't know how to run app of type %s" % type(info))

        if xvfb_proc:
            stop_xvfb(xvfb_proc)

        if not self.run_app_cleanup(info.app_cleanup):
            # if the clean up fails, log it but keep going
            logger.error("Cleanup [%s] failed", info.app_cleanup)

        return RunResult(result, stdout, stderr, timed_out=timed_out)


    def stage_instance(self,
                       info: gs.Gen_AppInfoForAnalysisTy,
                       inst: AppInstance
                      ) -> Optional[gs.Gen_AppInfoForAnalysisTy]:
        return get_info_copy(info, inst)


    def stage_default_instance(self,
                               info: gs.Gen_AppInfoForAnalysisTy
                              ) -> Optional[gs.Gen_AppInfoForAnalysisTy]:
        """Stage the default instance"""

        return self.stage_instance(info, get_test_app(info).get_default_instance())


    def unstage_instance(self, info):
        #type: (gs.Gen_AppInfoForAnalysisTy) -> None
        """Nothing to do for the local case since instances are not staged anywhere"""
        pass


    def add_temp_file(self,
                      filename,     #type: str
                     ):
        #type: (...) -> bool
        """Adds a temporary file to be managed by us

        We will make sure that it's available for other AppRunner commands.
        Once you're done with the file you can tell us to clear it.
        """
        self.temp_files.append(filename)
        return True


    def _do_clear_temp_file(self,
                            filename,     #type: str
                           ):
        #type: (...) -> bool
        """Does the actual work of deleting the file locally and remotely"""
        logger = ac2_logging.logger("app_runner_local")

        logger.debug("Clearing local temp file %s", filename)
        try:
            os.remove(filename)
        except Exception:
            logger.exception("Couldn't delete local temp file %s", filename)
            return False

        return True


    def clear_temp_file(self,
                        filename,     #type: str
                       ):
        #type: (...) -> bool
        """Deletes a file that has been passed to us as temporary"""

        # If filename is not in temp_files we let this exception
        # keep going
        self.temp_files.remove(filename)

        return self._do_clear_temp_file(filename)


    def clear_temp_files(self):
        #type: () -> bool
        """Clears all files that have been passed to us as temporary"""
        logger = ac2_logging.logger("app_runner_local")

        logger.debug("Clearing %d temp files", len(self.temp_files))

        it_worked = True

        while self.temp_files:
            filename = self.temp_files.pop()
            # We don't stop on errors
            if not self._do_clear_temp_file(filename):
                it_worked = False

        return it_worked


    @contextmanager
    def get_tunnel(self,
                   port: int,
                   direction: TunnelDirection
                  ) -> Iterator[None]:
        """No op contextmanager since in local there's no such thing as a tunnel"""
        yield


    # XXX: Explain me
    def get_tunnel_ip(self):
        #type: () -> str
        return '127.0.0.1'


    def add_folder(self, folder, dest):
        #type: (str, str) -> bool
        raise NotImplementedError("LocalAppRunner doesn't support adding folders yet")


    def get_folder(self, folder, dest):
        #type: (str, str) -> bool
        raise NotImplementedError("LocalAppRunner doesn't support getting folders yet")


    def delete_folder(self, folder: str) -> bool:
        raise NotImplementedError("LocalAppRunner doesn't support deleting folders yet")


    def delete_file(self, path: str) -> bool:
        return self.run_command(["rm", "-f", path]).ret == 0


class LocalSpawnApp(ts.SpawnApp):
    def __init__(self,
                 app_runner: ts.AppRunner,
                 info: ts.AppInfoForAnalysisTy,
                 param: Optional[str],
                 run_from: Optional[str]=None,
                 run_client: bool=True,
                 wrapper: Optional[Callable[[List[str]], List[str]]]=None,
                ) -> None:
        """Starts the passed app with the passed parameters

        - info is the app_info object for the app to spawn
        - param is a string to fill in the app info's cmd_args_format_str.

        If run_from is not None, it should be a path to a folder where
        we should run the app in (see cwd parameter to subprocess.Popen)

        If run_client is False and info is a ServerInfo, the client
        will not be run, only the server part.

        if wrapper is not None it is a callable that will be given
        the command we want to run (as a list) and it should return a
        modified command to run. Examples where this is useful:
        - call the app using valgrind .
        - call the app using setarch to disable ASLR
        If you need to pass parameters into the wrapper you can use a
        functools.partial object

        If something goes wrong, an exception is raised.
        """
        # Sanity checks
        if isinstance(info, (DeviceInfo, OSSFuzzInfo)):
            raise NotImplementedError("Unsupported AppInfo object: %s" % type(info))

        assert isinstance(app_runner, LocalAppRunner)

        if info.run_in_shell:
            # run_command_in_background hardcodes things to not run with a shell
            # because when running inside a shell, getting the PID of the real
            # APP is a pain. If you really need that functionality feel free to
            # implement something similar to what we do in the SSH AppRunner
            # case.
            raise NotImplementedError("Spawning apps running inside a shell is "
                                      "not fully supported, sorry")

        self.app_runner = app_runner
        self.info = info
        self.param = param
        self.run_from = run_from
        self.run_client = run_client
        self.wrapper = wrapper
        self.verbose_exit = False
        self.proc = None        #type: Optional[subprocess.Popen[bytes]]
        self.run_result = None      #type: Optional[RunResult]
        self.listener = None #type: Optional[ProcListener]


    def __enter__(self):
        #type: () -> LocalSpawnApp
        logger = ac2_logging.logger("app_runner_local")

        pre = self.app_runner.run_app_preamble(self.info, self.param)
        if pre is None:
            raise Exception("Couldn't run preamble to spawn app")

        cmd = pre['cmd']
        env = pre['env']
        self.xvfb_proc = pre['xvfb']

        self.used_sudo = False

        if self.wrapper is not None:
            cmd = self.wrapper(cmd)

            # If we have a wrapper and the program needs to run as root
            # chances are we're gonna have to run it with sudo (e.g.
            # for things like strace which will drop the setuid bit. note that
            # for setarch sudo will still not help us)
            if self.info.run_as_root:
                cmd = ['sudo'] + cmd
                self.used_sudo = True

        logger.debug("Launching app: '%s'", " ".join(cmd))

        proc = self.app_runner.run_command_in_background(cmd, env=env,
                                                         run_from=self.run_from)
        assert isinstance(proc, subprocess.Popen)
        self.proc = proc

        self.listener = ProcListener(self.proc)

        if isinstance(self.info, ServerInfo) and self.run_client:
            # For servers:
            # - Run the client
            # - Cleanup the client
            # - Return handle to server subprocess
            # XXX: There could be a race condition here where the server takes too long
            # to start and the client can't connect to it. I wonder if we should use
            # pyexpect to handle that (assuming we know that the server prints some
            # output once it's ready to go)
            assert pre['client_cmd'] is not None
            client_cmd = pre['client_cmd']
            logger.debug("Running client %s", client_cmd)

            res = execute_command_str(client_cmd, run_from=self.run_from)
            if res.ret != 0:
                raise Exception("Client failed to run, can't spawn app")

        return self


    def __exit__(self, exc_type, exc_value, traceback):
        #type: (Any, Any, Any) -> None
        """Stops the app started by spawn_app
        """
        assert self.proc
        assert self.listener

        logger = ac2_logging.logger("app_runner_local")
        if self.proc.poll() is None:
            logger.info("App still alive, killing")
            # If we spawned it with sudo we need to use kill to stop it.
            if self.used_sudo:
                kill_cmd = "sudo kill %d" % self.proc.pid
                execute_command_str(kill_cmd.split())
            else:
                self.proc.terminate()
            self.proc.wait()

        (stdout, stderr) = self.listener.get_results()

        exit_code = self.proc.returncode

        if self.verbose_exit:
            logger.info("App exited with status code %d", exit_code)
            logger.info("Here's stdout:\n%s", decode(stdout))
            logger.info("Here's stderr:\n%s", decode(stderr))

        if self.xvfb_proc:
            stop_xvfb(self.xvfb_proc)

        if not self.app_runner.run_app_cleanup(self.info.app_cleanup):
            # if the clean up fails, log it but keep going
            logger.error("Cleanup [%s] failed", self.info.app_cleanup)

        logger.debug("Return code for spawned app: %d", exit_code)
        self.run_result = RunResult(exit_code, stdout, stderr)


    def do_verbose_exit(self):
        #type: () -> None
        """Tells __exit__ to log retcode, stdout, and stderr"""
        self.verbose_exit = True


    def get_pid(self):
        #type: () -> Optional[int]
        assert self.proc

        return self.proc.pid


    def get_cwd(self):
        #type: () -> Optional[str]
        """Gets the cwd for this background app

        It doesn't seem like subprocess exposes an API for this so we
        just do a readlink on /proc/self.proc.pid/cwd
        """
        logger = ac2_logging.logger("app_runner_local")
        assert self.proc

        cwd_cmd = "readlink -e /proc/%s/cwd" % self.proc.pid

        logger.debug("Getting cwd using command %s", cwd_cmd)

        cwd = self.app_runner.get_command_output(cwd_cmd.split())
        if cwd is None:
            logger.error("Couldn't get cwd for spawned app using command: %s",
                         cwd_cmd)
            return None

        cwd = cwd.strip()

        logger.debug("Got cwd: %s", cwd)
        return cwd.decode()
