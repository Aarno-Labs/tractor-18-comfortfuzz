#!/usr/bin/env python
from __future__ import annotations

import os
import sys
from tempfile import mkstemp
from shutil import copy2

from typing import (
    Optional, Any, Callable, List, Union, cast, overload, Generic, TYPE_CHECKING,
)

import ac2_logging

import util.types as ts
import util.generics as gs

from comfortutils.testapp import (
    AppInstance,
    BuildableTestApp,
    get_test_app,
)

from util.app_info.app_info_util import (
    AppInfo,
    DeviceInfo,
    DeviceInfoForAnalysis,
    ServerInfo,
    OSSFuzzInfo,
    OSSFuzzInfoForAnalysis,
)

from .local import (
    LocalAppRunner,
    LocalSpawnApp,
)
# SSH, device and OSS-Fuzz runners are imported only when such an app is used.
if TYPE_CHECKING:
    from .ssh import SSHAppRunner
    from .firmadyne_docker import FirmadyneDockerAppRunner
    from .ossfuzz import OSSFuzzAppRunner


class AppRunnerManager:
    def __init__(self) -> None:
        self.app_runner: Optional[ts.AppRunner] = None

    @overload
    def __call__(self, info: DeviceInfo) -> FirmadyneDockerAppRunner:...

    @overload
    def __call__(self, info: OSSFuzzInfo) -> OSSFuzzAppRunner:...

    @overload
    def __call__(self, info: Union[AppInfo, ServerInfo]) -> \
        Union[LocalAppRunner, SSHAppRunner]:...

    @overload
    def __call__(self, info: None = None) -> ts.AppRunner:...

    def __call__(self, info: Optional[ts.AppInfoTy] = None) -> ts.AppRunner:
        if self.app_runner:
            return self.app_runner

        # Allow info object to be None for places where AppInfos
        # don't reach, but only if the AppRunner has been
        # initialized already
        if not info:
            raise ValueError("Couldn't try to get app runner without an "
                             "AppInfo if you're the first one to do it, sorry")

        self.app_runner = AppRunnerManager.get_new(info)
        return self.app_runner


    @overload
    @staticmethod
    def get_new(info: DeviceInfo) -> FirmadyneDockerAppRunner: ...

    @overload
    @staticmethod
    def get_new(info: OSSFuzzInfo) -> OSSFuzzAppRunner: ...

    @overload
    @staticmethod
    def get_new(info: Union[AppInfo, ServerInfo]) -> \
        Union[LocalAppRunner, SSHAppRunner]: ...

    @staticmethod
    def get_new(info: ts.AppInfoTy) -> ts.AppRunner:
        if isinstance(info, DeviceInfo):
            from .firmadyne_docker import FirmadyneDockerAppRunner
            return FirmadyneDockerAppRunner(info)
        if isinstance(info, OSSFuzzInfo):
            from .ossfuzz import OSSFuzzAppRunner
            return OSSFuzzAppRunner(info)
        if info.run_remote is not None:
            from .ssh import SSHAppRunner
            return SSHAppRunner(info)

        return LocalAppRunner(info)


get_app_runner = AppRunnerManager()

# Alias for get_app_runner so you can call it to set things
# up without caring about the return value.
setup_app_runner = get_app_runner


def get_new_app_runner(info: ts.AppInfoTy) -> ts.AppRunner:
    return AppRunnerManager.get_new(info)


def get_local_app_runner(info):
    #type: (ts.AppInfoTy) -> LocalAppRunner
    """Get a LocalAppRunner object

    For when you know you need to run an app locally even if the
    AppInfo says to run it remotely.
    """
    return LocalAppRunner(info)


def spawn_app(app_runner: ts.AppRunner,
              info: ts.AppInfoForAnalysisTy,
              param: Optional[str],
              run_from: Optional[str]=None,
              run_client: bool=True,
              wrapper: Optional[Callable[[List[str]], List[str]]]=None,
             ) -> ts.SpawnApp:
    """Returns a SpawnApp object for the passed AppInfo/AppRunner objects

    You can use SpawnApp as a context manager which will start the app
    for you and once you exit the 'with' block it will stop it.
    """
    # A runner of these classes can only exist if its module was imported.
    sh = sys.modules.get(__name__ + '.ssh')
    if sh and isinstance(app_runner, sh.SSHAppRunner):
        return sh.SSHSpawnApp(app_runner, info, param, run_from,
                              run_client, wrapper)

    fd = sys.modules.get(__name__ + '.firmadyne_docker')
    if fd and isinstance(app_runner, fd.FirmadyneDockerAppRunner):
        return fd.FirmadyneDockerSpawnApp(app_runner, info, param, run_from,
                                          run_client, wrapper)

    of = sys.modules.get(__name__ + '.ossfuzz')
    if of and isinstance(app_runner, of.OSSFuzzAppRunner):
        return of.OSSFuzzSpawnApp(app_runner, info, param, run_from,
                                  run_client, wrapper)

    return LocalSpawnApp(app_runner, info, param, run_from,
                         run_client, wrapper)


class InstanceRunner(Generic[gs.Gen_AppInfoForAnalysisTy]):
    """A context manager to run things on an application instance

    The application instance will be automatically managed for you,
    for example, sending it to the remote host or firmadyne image and
    cleaning it up when done. You can also add temporary files to it
    which will be automagically cleared when the context manager is done.
    """
    def __init__(self,
                 info: gs.Gen_AppInfoForAnalysisTy,
                 app_runner: ts.AppRunner,
                 runner: str='none',
                 exe: Optional[str]=None,
                ) -> None:
        """Constructor

        Pass a different runner if you don't want an uninstrumented instance.

        If exe is not None a binary instance will be built using that binary
        as the instance's executable. Note that this will only work if
        runner is 'none'.
        """
        logger = ac2_logging.logger("app_runner")

        self.app_runner = app_runner
        self.app = get_test_app(info)

        if isinstance(info, (DeviceInfo, DeviceInfoForAnalysis)):
            if exe is not None:
                raise ValueError("DeviceInfos don't support changing the AppInfo's exe")

            # Currently there's no reason to build DeviceInfo instances since they're
            # fake instances.
            self.inst = self.app.get_new_instance(runner=runner)
        elif isinstance(info, (OSSFuzzInfo, OSSFuzzInfoForAnalysis)):
            if exe is not None:
                raise ValueError("OSSFuzzInfos don't support changing the AppInfo's exe")

            self.inst = self.app.get_new_instance(runner=runner)

            ret = self.inst.build(quiet=True)
            if ret != 0:
                self.app.remove_instance(self.inst.inst_id)
                raise Exception("Couldn't build instance %s with runner %s: %d" %
                                (self.inst.inst_id, runner, ret))
        else:
            assert isinstance(self.app, BuildableTestApp)
            # Without this cast mypy complains:
            #   Argument 1 to "get_uninstrumented_instance" of "BuildableTestApp" has
            #   incompatible type "gs.Gen_AppInfoForAnalysisTy"; expected
            #   "Union[AppInfoForAnalysis, ServerInfoForAnalysis]"
            # I can't figure out why the isinstance() checks don't do the trick
            #   --mypy-sad
            buildable_info = cast(ts.LocallyBuildableInfoForAnalysisTy, info)
            if runner == 'none':
                inst = self.app.get_uninstrumented_instance(buildable_info, exe)
                if inst is None:
                    raise Exception("Couldn't get uninstrumented instance. Exe was %s" % exe)
            else:
                # We only build binary instances if they're uninstrumented (ie.
                # runner is 'none')
                assert exe is None

                inst = self.app.get_new_instance(runner=runner)
                ret = inst.build(quiet=True)
                if ret != 0:
                    self.app.remove_instance(inst.inst_id)
                    raise Exception("Couldn't build instance %s with runner %s: %d" %
                                    (inst.inst_id, runner, ret))

            self.inst = inst

        inst_info = app_runner.stage_instance(info, self.inst)
        if inst_info is None:
            self.app.remove_instance(self.inst.inst_id)
            raise Exception("Couldn't stage instance")

        self.inst_info = inst_info

        logger.debug("InstanceRunner for instance %s ready for use", self.inst.inst_id)


    def __enter__(self):
        #type: () -> InstanceRunner
        # We did everything in __init__ so nothing to do here
        return self


    def __exit__(self, exc_type, exc_value, traceback):
        #type: (Any, Any, Any) -> None
        """Cleanup instance and any temp files"""
        logger = ac2_logging.logger("app_runner")

        # Don't really care if this failed, I think? But catch exceptions in
        # here so that we get an orderly shutdown *and* a proper report
        # of what went wrong
        try:
            if not self.app_runner.clear_temp_files():
                logger.warning("Couldn't clear all temp files for Instance Runner")
        except Exception:
            logger.exception("Couldn't clear all temp files for Instance Runner")

        assert self.inst_info
        self.app_runner.unstage_instance(self.inst_info)
        self.app.remove_instance(self.inst.inst_id)


    def add_temp_file(self,
                      filename,     #type: str
                     ):
        #type: (...) -> bool
        return self.app_runner.add_temp_file(filename)


def stage_file(app_runner: ts.AppRunner,
               the_file: str,
               suffix: str) -> str:
    """Stages the passed file using the passed app_runner

    Instead of staging the passed file, we make a copy, then add that as a temp
    file to the passed AppRunner.

    We do that because the temp file contract in the AppRunner API
    is that clearing the temp file means deleting the original file too. This
    makes life super easy for some parts of the code (all InstanceRunner users)
    but for some others it would be a problem. For example, the code that uses
    the bug checker expects the file to still be around afterwards
    (the overflow search will use it to compute flipped branchs in case a
    bug wasn't found).

    suffix is a string to use for the temporary filename's suffix
    (see mkstemp docs for details).

    Returns the path to the staged file. It is your responsibility
    to call app_runner.clear_temp_file() on that returned file once
    you're done with it.

    If something goes wrong an exception is raised.
    """
    logger = ac2_logging.logger("app_runner")

    # Paranoia
    if not os.path.exists(the_file):
        raise ValueError("File to stage %s doesn't exist" % the_file)

    # Make a copy of the file that we can stage and clean up
    # by ourselves.
    (temp_file_fd, temp_file) = mkstemp(prefix=os.path.basename(the_file),
                                        suffix=suffix)
    os.close(temp_file_fd)
    # Use copy2 instead of copyfile so the destination file has the same
    # mode and permissions.
    copy2(the_file, temp_file)

    logger.debug("Staging file %s using temporary file %s", the_file, temp_file)

    # Stage the input file
    if not app_runner.add_temp_file(temp_file):
        raise Exception("Couldn't stage file %s" % temp_file)

    return temp_file
