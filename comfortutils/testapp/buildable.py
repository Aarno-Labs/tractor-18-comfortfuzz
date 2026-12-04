#!/usr/bin/env python

from __future__ import annotations

import os
import shutil
import tempfile
import datetime
from pathlib import Path

from typing import (
    Optional, Type, List,
)

from distutils.dir_util import (
    copy_tree,
    remove_tree,
)

from .base_classes import (
    BASE_APP_INSTANCE,
    DEFAULT_APP_INSTANCE,
    AppInstance,
    TestApp,
)
from .make_builder import MakeBuilder

import ac2_logging
from util.runner_util import execute_command_str
from util.app_info.app_info_util import (
    AppInfo,
    ServerInfo,
    is_locally_buildable_for_analysis,
)
from util.remote_util import (
    send_folder,
    get_folder,
)
from util.utils import get_app_home
import util.types as ts


class BuildableAppInstance(AppInstance):
    """Class for managing a single build of a test application.

    AppInstance provides functionality related to a particular build of a
    test application such as building from source or running analysis."""

    hybrid_preamble = 'benchmark-apps/hybrid/apps'

    def __init__(self, test_app, inst_id, builder_cls=MakeBuilder,
                 runner=None, unpack=True):
        #type: (BuildableTestApp, str, Type[MakeBuilder], Optional[str], bool) -> None
        """Creates a new instance for the passed BuildableTestApp

        if runner is not None it should be a string with the
        runner that you want to target for this instance (e.g. 'none' or
        'asan'). This runner will be used for all make operations (unpack,
        build, clean, etc).

        The instance is identified by inst_id which is also the name of the
        subfolder where the instance will be built

        If unpack is True, the base folder will be copied over, and make
        unpack will be run on the instance. If it's False, we will only
        copy the base folder.
        """
        # circular import hell
        from util.app_info.app_info_util import ANALYSIS_FOLDER

        logger = ac2_logging.logger("testapp")

        logger.trace("Creating new app instance at %s", inst_id)
        self.test_app = test_app
        self.inst_id = inst_id
        self.inst_dir = test_app.get_instance_dir(inst_id)
        self.analysis_dir = os.path.join(self.inst_dir, ANALYSIS_FOLDER)
        self.install_dir = os.path.join(self.inst_dir, 'install')
        self.bin_dir = os.path.join(self.install_dir,
                                    self.test_app.exe_folder)

        self.builder = builder_cls(self.inst_dir, runner=runner)

        # copy the base build if we need to. we need to check for a file
        # inside of the inst folder and not just the folder, because
        # if you get a temporary folder with tempfile, it will
        # create the folder for you.
        if unpack and not os.path.exists(os.path.join(self.inst_dir, 'Makefile')):
            logger.trace("Copying over base folder %s to %s",
                         self.test_app.base_dir, self.inst_dir)
            # shutil refuses to copy over an existing dir (created by mkdtemp)
            # so we use copy_tree from distutils instead to avoid having
            # to delete and then do the copy.
            copy_tree(self.test_app.base_dir, self.inst_dir)

            # and be nice and unpack the new app
            logger.trace("Unpacking app instance %s", self.inst_dir)
            retval = self.unpack()
            if retval != 0:
                raise Exception("Error unpacking instance in %s" %
                                self.inst_dir)

        self.executable: str = os.path.join(self.bin_dir, self.test_app.exe_name)
        logger.trace("Instance %s created. Executable will be %s",
                     self.inst_id, self.executable)

    @staticmethod
    def instance_built(test_app, inst_id):
        #type: (BuildableTestApp, str) -> bool
        """Checks if the passed instance already exists and has been built"""
        inst_dir = test_app.get_instance_dir(inst_id)

        if not os.path.isdir(inst_dir):
            return False

        bin_dir = os.path.join(inst_dir, 'install', test_app.exe_folder)

        return os.path.isfile(os.path.join(bin_dir, test_app.exe_name))

    def get_executable(self):
        #type: () -> str
        return self.executable

    def unpack(self, quiet=True):
        #type: (bool) -> int
        """Unpack the test app and its dependencies

        The actual work is done by the builder class. Returns 0 if all goes well,
        otherwise it returns the exit code from doing the unpacking.
        """
        return self.builder.unpack(quiet)

    def clean(self):
        #type: () -> int
        """Clean this instance.

        Returns 0 if all goes well, otherwise it returns the exit code from doing the cleaning.
        """
        return self.builder.clean()

    def build(self, quiet=False, do_compilation_database=False):
        #type: (bool, bool) -> int
        """Build the test app from source

        If do_compilation_database is True, we will use 'bear' to wrap
        around make and generate a compilation database that clang
        can use later on. The compilation database will be at the top
        of the instance folder, and called compile_commands.json

        Returns 0 if all goes well, the exit code of the build process if
        the build fails, or -1 if the build didn't fail but we can't find
        the built executable.
        """
        logger = ac2_logging.logger("testapp")
        start_time = datetime.datetime.now()

        logger.trace("Building instance %s", self.inst_id)

        retcode = self.builder.build(quiet, do_compilation_database)

        if retcode:
            logger.error("Build failed with exit code %d", retcode)
            return retcode

        # paranoia
        if not os.path.exists(self.executable):
            logger.error("Couldn't find executable %s after build finished",
                         self.executable)
            return -1

        build_elapsed = datetime.datetime.now() - start_time
        logger.trace("<build_time>: %s", build_elapsed)
        return 0

    def reset_file(self, default_file):
        #type: (str) -> None
        instance_path = self.convert_path(default_file)
        if instance_path is None:
            raise Exception("Couldn't convert path %s to copy it" % default_file)

        shutil.copyfile(os.path.expanduser(default_file), os.path.expanduser(instance_path))

    def convert_path(self,
                     incoming_path: str,
                     src_inst: Optional[AppInstance] = None,
                    ) -> Optional[str]:
        """Converts a path to belong to this instance

        If src_inst is None, the path is converted from the default instance.
        Otherwise the path will be converted from that instance into this.
        In this case, src_inst should be an BuildableAppInstance object.
        """
        logger = ac2_logging.logger("testapp")
        logger.trace("converting path %s to belong to this instance %s",
                     incoming_path, self.inst_id)
        # The names of the user's root directory may be different,
        # it might start with a mount point or a home directory
        # so force them to be the same before we substitute

        # Only patch things in the benchmark-apps/hybrid/apps directory
        if not self.hybrid_preamble in incoming_path:
            return None

        if src_inst is None:
            if src_inst:
                assert isinstance(src_inst, BuildableAppInstance)
            src_dir = self.test_app.default_dir
        else:
            src_dir = src_inst.inst_dir

        # find benchmark-apps/hybrid/apps in the incoming path
        default_preamble_start = src_dir.index(self.hybrid_preamble)

        # find preamble in the incoming
        incoming_preamble_start = incoming_path.index(self.hybrid_preamble)

        # src direct's preamble
        default_preamble = src_dir[:default_preamble_start]

        # incoming after the preamble
        incoming_suffix = incoming_path[incoming_preamble_start:]

        # put src preamble together with incoming suffix
        incoming_adjusted = os.path.join(default_preamble, incoming_suffix)

        inst_dir_full = os.path.realpath(self.inst_dir)

        if not src_dir in incoming_adjusted:
            raise Exception("Can't convert path: [%s] not in [%s]" %
                            (src_dir, incoming_adjusted))

        # now adjust
        return incoming_adjusted.replace(src_dir, inst_dir_full)

    def copy_to(self, dest_id, runner=None):
        #type: (str, Optional[str]) -> BuildableAppInstance
        """Copies this instance to a new one called dest_id

        It will copy all the files over.

        If runner is not None it should be a string with the runner that you
        want to target for this instance (e.g. 'none' or 'asan').

        If something goes wrong it will return None. If dest_id already
        exists we will blindly copy over it. What the result of that
        operation is may be unpredictable.

        If all goes well, you get back an instance object for the
        destination.
        """
        logger = ac2_logging.logger("testapp")
        logger.trace("Copying instance %s to %s", self.inst_id, dest_id)
        dest_path = self.test_app.get_instance_dir(dest_id)
        copy_tree(self.inst_dir, dest_path)

        logger.trace("Creating BuildableAppInstance object for %s", dest_id)

        return BuildableAppInstance(self.test_app, dest_id, runner=runner)

    def get_local_base_folder(self) -> str:
        """Returns the path to the folder containing the instance locally"""
        return self.inst_dir

    def get_runtime_base_folder(self) -> str:
        """Returns the path to the folder containing the instance at runtime

        At the moment BuildableAppInstances are always local so this is
        the same as get_local_base_folder
        """
        return self.get_local_base_folder()

    def read_file(self,
                  path: str,
                  local_path: str,
                 ) -> None:
        """Makes the instance file located at path available at local_path

        If something goes wrong, we raise an exception
        """
        # paranoia, make sure the path being requested belongs to us
        inst_dir = Path(self.inst_dir)
        if inst_dir not in Path(path).parents:
            raise ValueError("Cannot read file %s that doesn't belong to us %s" %
                             (path, self.inst_dir))

        shutil.copy2(path, local_path)

    def write_file(self,
                   path: str,
                   local_path: str,
                  ) -> None:
        """Copies the file located at local_path to the instance under path

        If something goes wrong raise an exception
        """
        # paranoia, make sure the path being requested belongs to us
        if Path(self.inst_dir) not in Path(path).parents:
            raise ValueError("Cannot write file %s that doesn't belong to us %s" %
                             (path, self.inst_dir))

        shutil.copy2(local_path, path)

class BuildableTestApp(TestApp):
    """Class for a test application that can be built.

    Provides utilities for creating and managing builds of a given application.
    """
    # Configuration
    UNINSTRUMENTED_APP = 'uninstrumented'
    GLLVM_APP = 'gllvm'
    COVERAGE_APP = 'coverage'

    def __init__(self, info):
        #type: (ts.LocallyBuildableInfoTy) -> None
        """Creates a new BuildableTestApp instance for the passed app info object"""

        self.app_id = info.app_name

        self.app_dir = os.path.realpath(os.path.join(get_app_home(), self.app_id))

        if not os.path.isdir(self.app_dir):
            raise Exception("ERROR: Application %s does not exist in %s" %
                            (self.app_id, get_app_home()))

        # location of clean base for builds
        self.base_dir = os.path.realpath(os.path.join(self.app_dir,
                                                      BASE_APP_INSTANCE))

        if not os.path.isdir(self.base_dir):
            raise Exception("ERROR: Application %s doesn't have base folder %s" %
                            (self.app_id, self.base_dir))

        self.exe_name = info.exe_name
        self.exe_folder = info.exe_folder

        # location of default build
        self.default_dir = os.path.realpath(os.path.join(self.app_dir,
                                                         DEFAULT_APP_INSTANCE))

    def get_instance_dir(self, inst_id):
        #type: (str) -> str
        """Returns the path to the passed instance"""
        return os.path.realpath(os.path.join(self.app_dir, inst_id))

    def get_default_instance(self, runner=None):
        #type: (Optional[str]) -> BuildableAppInstance
        return BuildableAppInstance(self, DEFAULT_APP_INSTANCE, runner=runner)

    def get_default_instance_path(self) -> str:
        return os.path.join(self.app_dir, DEFAULT_APP_INSTANCE)

    def has_default_instance_built(self):
        #type: () -> bool
        """Returns True if we already have a default instance built and ready to go"""
        return BuildableAppInstance.instance_built(self, DEFAULT_APP_INSTANCE)

    def has_gllvm_instance(self):
        #type: () -> bool
        return self.has_instance(BuildableTestApp.GLLVM_APP)

    def get_gllvm_instance(self):
        #type: () -> BuildableAppInstance
        return self.get_instance(BuildableTestApp.GLLVM_APP, runner='gllvm')

    def build_gllvm(self, rebuild=False, quiet=True):
        #type: (bool, bool) -> BuildableAppInstance
        """Compile the app with gllvm"""

        logger = ac2_logging.logger("gllvm_build")

        if rebuild and self.has_gllvm_instance():
            self.remove_instance(BuildableTestApp.GLLVM_APP)

        inst = self.get_gllvm_instance()

        if inst is None:
            raise Exception("Couldn't get instance to build with GLLVM")

        logger.trace("Got app instance %s, building with gllvm", inst.inst_id)
        if inst.build(quiet=quiet, do_compilation_database=False):
            raise Exception("Couldn't build app with gllvm")

        return inst

    def has_coverage_instance(self) -> bool:
        """Returns True if we already have a coverage instance built and ready to go"""
        return BuildableAppInstance.instance_built(self, BuildableTestApp.COVERAGE_APP)

    def get_coverage_instance(self) -> BuildableAppInstance:
        """Returns a BuildableAppInstance for the coverage build"""
        return BuildableAppInstance(self, BuildableTestApp.COVERAGE_APP, runner='coverage')

    def build_coverage(self, rebuild: bool = False, quiet: bool = True) -> BuildableAppInstance:
        """Compile the app with LLVM coverage instrumentation

        The build is placed under the 'coverage' instance directory so it
        lives alongside (not on top of) any existing 'default' dfsan build.
        """
        logger = ac2_logging.logger("coverage_build")

        if rebuild and self.has_instance(BuildableTestApp.COVERAGE_APP):
            self.remove_instance(BuildableTestApp.COVERAGE_APP)

        inst = self.get_coverage_instance()

        logger.trace("Got app instance %s, building with coverage", inst.inst_id)
        if inst.build(quiet=quiet):
            raise Exception("Couldn't build app with coverage instrumentation")

        return inst

    def has_instance(self, inst_id):
        #type: (str) -> bool
        inst_dir = self.get_instance_dir(inst_id)

        return os.path.isdir(inst_dir)

    def get_instance(self, inst_id, runner=None):
        #type: (str, Optional[str]) -> BuildableAppInstance
        return BuildableAppInstance(self, inst_id, runner=runner)

    def get_new_instance(self, runner=None):
        #type: (Optional[str]) -> BuildableAppInstance
        new_path = tempfile.mkdtemp(prefix='build-', dir=self.app_dir)
        new_id = os.path.basename(new_path)
        return BuildableAppInstance(self, new_id, runner=runner)

    def remove_instance(self, inst_id):
        #type: (str) -> None
        instance_path = os.path.join(self.app_dir, inst_id)
        # distutils.dir_util has some global state that remembers which
        # copy_tree calls you've made before and it will silently
        # drop requests to do the same copy again. That is unless you
        # call remove_tree which updates the global state. What a PoS.
        #
        # But using shutil is also a no-go when we do mkdtemp. I'm
        # just about to roll my own copy tree code, @#!@!@$$%!!!**
        remove_tree(instance_path)

    def get_instance_id_list(self):
        #type: () -> List[str]
        inst_list = os.listdir(self.app_dir)
        inst_list.remove('base')
        return inst_list

    def get_uninstrumented_instance(self,
                                    info,       #type: ts.LocallyBuildableInfoForAnalysisTy
                                    exe=None,   #type: Optional[str]
                                   ):
        #type: (...) -> Optional[BuildableAppInstance]
        logger = ac2_logging.logger("testapp")
        if exe:
            logger.info("Using binary %s for uninstrumented operation", exe)

            return self.get_binary_instance(info, exe, force=True)

        logger.info("Building new uninstrumented instance of the app from source")

        inst = self.get_new_instance(runner='none')
        logger.trace("Building uninstrumented app in instance %s", inst.inst_id)
        ret = inst.build(quiet=True)
        if ret != 0:
            logger.error("Couldn't build uninstrumented app in instance %s: %d",
                         inst.inst_id, ret)
            self.remove_instance(inst.inst_id)
            return None

        return inst

    def get_binary_instance(self,
                            info,                             #type: ts.LocallyBuildableInfoForAnalysisTy
                            binary,                           #type: str
                            name=UNINSTRUMENTED_APP,          #type: str
                            force=False                       #type: bool
                           ):
        #type: (...) -> Optional[BuildableAppInstance]
        """Builds an instance for the passed binary

        Creates a fake instace in the filesystem which uses the passed binary
        as the executable, and then builds a BuildableAppInstance object to
        represent it.

        Some sketchy things are done to try to preserve the illusion:
        - If info represents a ServerApp, it will grab the client from the
          default instance (which we assume has been built) and copy it over
          to the executable folder
        - You can define a 'fixup' function which will be called once the
          instance is setup to do whatever finishing touches are needed to
          make the instance look like the real thing. e.g. you can use it
          to set the binary setuid.

        If something goes wrong None is returned.
        """
        logger = ac2_logging.logger("testapp")
        logger.info("Building instance %s for binary %s", name, binary)

        if self.has_instance(name):
            if not force:
                logger.trace("Instance already exists, all done")
                return self.get_instance(name)

            logger.trace("Instance %s already exists, removing", name)
            self.remove_instance(name)

        inst = BuildableAppInstance(self, name)
        if inst is None:
            return None

        logger.trace("Creating fake install folders for new instance")
        os.makedirs(inst.bin_dir)

        logger.trace("Copying executable %s to %s", binary, inst.executable)
        cmd = ["sudo", "cp", "-a", binary, inst.executable]
        ret = execute_command_str(cmd).ret
        if ret != 0:
            logger.error("Couldn't copy executable: %d", ret)
            self.remove_instance(inst.inst_id)
            return None

        # See if the app needs some fixing up for binary instances
        if info.binary_instance_fixup:
            logger.trace("Running fixup function %s", info.binary_instance_fixup)
            try:
                info.binary_instance_fixup(inst)
            except Exception:
                logger.exception("Couldn't fix up binary instance with function %s",
                                 info.binary_instance_fixup)
                self.remove_instance(inst.inst_id)
                return None

        # If it's a server, we'll also need the client. We'll just grab
        # that from the default instance
        if isinstance(info, AppInfo):
            return inst

        if not isinstance(info, ServerInfo):
            raise NotImplementedError("Unsupported app type %s" % type(info))

        logger.trace("App is a ServerInfo, copying client from default instance")
        if not self.has_default_instance_built():
            logger.error("For ServerInfo apps you need to have the default instance "
                         "built so we can grab the client")
            self.remove_instance(inst.inst_id)
            return None

        client = inst.convert_path(info.client_path)
        assert client is not None

        logger.trace("Copying client from %s to %s", info.client_path, client)

        shutil.copy2(info.client_path, client)

        return inst

class RemoteBuildableAppInstance(BuildableAppInstance):
    """A subclass of BuildableAppInstance for apps that run on a remote machine"""
    def __init__(self,
                 app: 'RemoteBuildableTestApp',
                 inst_id: str,
                 builder_cls: Type[MakeBuilder] = MakeBuilder,
                 runner: Optional[str] = None,
                 unpack: bool =True,
                ) -> None:
        self.test_app: 'RemoteBuildableTestApp'
        super(RemoteBuildableAppInstance, self).__init__(app, inst_id, builder_cls,
                                                         runner, unpack)

    def sync_to(self) -> None:
        """Makes sure the contents of the remote instance folder are in sync with the local one

        We don't sync the build folder since that can get really big
        and it shouldn't be needed at build time.

        If something goes wrong an exception is raised.
        """
        # circular import hell
        from util.app_info.app_info_util import ANALYSIS_FOLDER

        logger = ac2_logging.logger("remote_testapp")
        logger.trace("Syncing instance folder to remote machine")

        if not send_folder(self.test_app.host, self.get_local_base_folder(),
                           self.get_runtime_base_folder(),
                           exclude='build/'):
            raise RuntimeError("Couldn't sync local folder %s to remote one %s" %
                               (self.get_local_base_folder(),
                                self.get_runtime_base_folder()))

    def sync_from(self) -> None:
        """Makes sure the contents of the local instance folder are in sync with the remote one

        We only sync the install and analysis folders since those are the ones
        that matter at runtime, and syncing the build folder can be a lot.

        If something goes wrong an exception is raised
        """
        # circular import hell
        from util.app_info.app_info_util import ANALYSIS_FOLDER

        logger = ac2_logging.logger("remote_testapp")
        logger.trace("Syncing instance folder from remote machine")

        if not get_folder(self.test_app.host, self.get_runtime_base_folder(),
                          self.get_local_base_folder()):
            raise RuntimeError("Couldn't sync remote folder %s to local one %s" %
                               (self.get_runtime_base_folder(),
                                self.get_local_base_folder()))

    def get_local_base_folder(self) -> str:
        """Returns the path to the folder containing the instance locally"""
        return self.inst_dir

    def get_runtime_base_folder(self) -> str:
        """Returns the path to the folder containing the instance locally
        """
        return os.path.join(self.test_app.REMOTE_FOLDER,
                            self.test_app.app_id, self.inst_id)

class RemoteBuildableTestApp(BuildableTestApp):
    """A subclass of BuildableTestApp for apps that run on a remote machine"""
    REMOTE_FOLDER = os.path.join(tempfile.gettempdir(), "comfortfuzz")

    def __init__(self, info: ts.LocallyBuildableInfoTy) -> None:
        # paranoia
        run_remote = getattr(info, 'run_remote', None)
        if not run_remote:
            raise RuntimeError("Passed app info should be run remotely")
        self.host = run_remote['host']

        super(RemoteBuildableTestApp, self).__init__(info)

    def get_default_instance(self,
                             runner: Optional[str] = None,
                            ) -> RemoteBuildableAppInstance:
        return RemoteBuildableAppInstance(self, DEFAULT_APP_INSTANCE, runner=runner)

    def get_instance(self,
                     inst_id: str,
                     runner: Optional[str] = None,
                    ) -> RemoteBuildableAppInstance:
        return RemoteBuildableAppInstance(self, inst_id, runner=runner)

    def get_new_instance(self,
                         runner: Optional[str] = None,
                        ) -> RemoteBuildableAppInstance:
        new_path = tempfile.mkdtemp(prefix='build-', dir=self.app_dir)
        new_id = os.path.basename(new_path)
        return RemoteBuildableAppInstance(self, new_id, runner=runner)
