"""Util functions for app_info classes and code

Functions that go here are used by both the app_info classes
and the app_info module to avoid circular imports

Types are in app_info_util.pyi because you can't declare member
variable types in python 2 syntax
"""
from __future__ import annotations

import os
import sys
import importlib
import subprocess
from copy import deepcopy
import shutil
from dataclasses import (
    dataclass,
    field,
)
from inspect import (
    getmembers,
    isfunction,
)

from typing import (
    Dict, Optional, Callable, List,
    Union, Type, Any, TYPE_CHECKING,
    cast, Tuple, Mapping,
)

from mypy_extensions import TypedDict
from typing_extensions import (
    Literal, TypeGuard,
)

# We use attr instead of dataclass because it allows us to have inheritance
# with default values in the base class.
import attr

import ac2_logging
import util.types as ts
import util.generics as gs
from util.app_info.ossfuzz_helpers import to_importable
from util.utils import get_file_format


if TYPE_CHECKING:
    # Without the TYPE_CHECKING guard this becomes a circular import
    from comfortutils.testapp import (
        BuildableAppInstance,
        OSSFuzzAppInstance,
        DeviceAppInstance,
        AppInstance,
        DEFAULT_APP_INSTANCE,
)


ANALYSIS_FOLDER = 'analysis'

AppInfoParams = Dict[str, str]
AppInfoConstructor = Callable[[AppInfoParams], ts.AppInfoTy]
EnvVars = Dict[str, str]
GetEnvVarsFunc = Callable[[ts.AppInfoForAnalysisTy], EnvVars]

# Describes how to run on an app on a remote machine using
# AppRunner.ssh
RunRemoteSpec = TypedDict('RunRemoteSpec',
                          {
                           # hostname of the machine where we should run things.
                           # Your ssh config should be set up so we can do
                           # passwordless loging using this hostname
                           'host': str,
                           # Function to generate a command to stop the remote
                           # program if it doesn't on its own. Only applicable to
                           # servers
                           'stop': Callable[[ts.LocallyBuildableInfoForAnalysisTy], str],
                           # Function to generate a command to get the pid of
                           # the running program
                           'get_pid': Callable[[ts.LocallyBuildableInfoForAnalysisTy], str],
                          })

@dataclass
class RunFirmadyneDockerSpec:
    """Describes how to run the app in firmadyne running inside of a docker container."""
    # Name of the docker image to use to run this
    # emulation
    docker_image: str
    # - The ip address of the firmadyne image in the
    # docker <-> firmadyne internal network.
    image_ip: str
    # - The ip addres of the docker container in the
    # docker <-> firmadyne internal network.
    container_ip: str
    # Where firmadyne is installed in this docker image.
    firmadyne_dir: str = '/firmadyne/firmadyne'
    # Script to use to start up the image.
    run_script: str = 'run.sh'
    # Commands to execute upon image boot
    boot_commands: List[str] = field(default_factory=list)


# This contains fields that are common to all *Info classes
# - frozen=True makes it possible to control how these fields are modified
# - eq=False forces equality to be done by object id instead of by the
# attributes. we need this so we can use these objects as dict keys, because
# some of the fields are not hashable (e.g. they're dicts).
@attr.s(auto_attribs=True, frozen=True, eq=False)
class BaseAppInfo:
    # The name of the application. Appending this name to "benchmark-apps:hybrid/apps/"
    # should be the valid directory for the application
    app_name: str
    # dictionary or function to generate environment variables under which the
    # application will run.
    # Useful when:
    # - you want to make sure the app is running using instrumented
    # libraries instead of the system ones. in this case you'll want to implement
    # it as a callable so that you're linking with the libraries for the right
    # instance.
    # - pass special DFSAN_OPTIONS
    # See pco_info.py for an example of using a function which will set
    # LD_LIBRARY_PATH to the install/lib folder for the app instance that the AppInfo
    # is associated with.
    #
    # When I did
    #   = attr.ib(default=attr.Factory(dict))
    # mypy got mad. so we use this construct instead.
    env_vars: Union[GetEnvVarsFunc, EnvVars] = attr.ib()
    @env_vars.default
    def empty_dict(self):
        return {}

    # If True, don't log the program's stdout/stderr. This is necessary when
    # the program prints tons and tons of output, and logging it all will
    # fill up hippo's hard drive
    run_silently: bool = False
    # A list of commands or a callable to run before any execution of
    # the application.
    # For a list of commands example see dlink_dir859_info.py
    # For a callable see dnsmasq_Info.py
    app_setup: Optional[ts.SetupCleanupFn] = None
    # A list of commands or a callable to run after any execution of
    # the application.
    # For a list of commands example see dlink_dir859_info.py
    # For a callable see dnsmasq_Info.py
    app_cleanup: Optional[ts.SetupCleanupFn] = None
    # If true, use the http mutator. Only use this if the seed is 'real'
    # http
    use_http_mutator: bool = False
    # If true, use the PNG mutator. Parses the seed as a PNG and
    # recomputes chunk CRCs after applying mutations, so that libpng's
    # CRC validation is satisfied even after bytes are changed.
    use_png_mutator: bool = False
    # If true, use the MAVLink mutator. Parses the seed as a MAVLink v2
    # packet and recomputes the X.25 CRC after applying mutations, so
    # that the mutated packet passes MAVLink's checksum validation.
    use_mavlink_mutator: bool = False
    # If true, use the ZIP mutator. Parses the seed as a PKZIP archive
    # and limits mutations to variable-length regions (file data of
    # stored entries, file names, extra fields, comments). For stored
    # entries the file-data CRC32 is recomputed in both the local file
    # header and the matching central directory header.
    use_zip_mutator: bool = False
    # Run this function on any generated input before
    # using it/writing it to the input file. This is much
    # easier than using a client when it's difficult for the
    # client to tell what needs to be escaped
    #
    # Note that, in order to work correctly, it must not add to the front
    # of the input (but the input has a lot of padding in the front that
    # can be overwritten), and must not overwrite the back of the input
    # (since there is usually not padding at the end), but can add to it
    escape_input: Optional[Callable[[gs.InputPayload], gs.InputPayload]] = None
    # Meant for implementing http quoting for string based inputs.
    quote_input: Optional[Callable[[str], str]] = None


    def update(self: ts.T,
               **changes: Any) -> ts.T:
        """Copy this object and perform changes described in the passed dictionary"""
        return attr.evolve(self, **changes)


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class AppInfo(BaseAppInfo):
    # the name of the binary. This name will be appended to
    # benchmark-apps:hybrid/apps/self.app_name/instance_name/install/self.exe_folder/
    # to get the full path for the executable
    exe_name: str
    # AppInfo only stuff from here on.
    # send TERM signal after these many seconds
    soft_timeout: int
    # send KILL signal after theses additional seconds
    hard_timeout: int

    # The name of the folder where the app executable is. By default this
    # is bin but you can override it with this parameter.
    exe_folder: str = 'bin'
    # The application parameters, the %s will be replaced with a generated input
    # file.
    # This can either be a hardcoded string or a function which gets passed
    # an AppInfo object and returns the command line parameters to use
    # for that particular instance of the app. See nginx_info for an example on how
    # this is used.
    app_params: Union[Callable[[ts.AppInfoForAnalysisTy], str], str] = '%s'
    # If True, the program will be run through a shell (see subprocess.Popen
    # documentation for details on this). This allows us you to put shell
    # operations as part of the app_params member, e.g. redirect stdout to
    # /dev/null. See gunzip_info.py for an example
    run_in_shell: bool = False
    # True if this application needs a display server to run. In that case
    # we will launch Xvfb and set up the environment for the app to display
    # itself in there.
    launch_xvfb: bool = False
    # A malloc expression may consist of many operations (height * (width + 7)/8).
    # True indicates only the top level of the expression will be evaluated for an
    # overflow. False indicates in addition to top level, each sublevel will also
    # be evaluated for an overflow. Evaluating each sublevel may take a long time,
    # in which case you'd want to set this to True.
    # Only applies to Malloc sinks.
    overflow_top_level_only: bool = False
    # True indicates do not allow the overflow to be negative in 32 bit space.
    # False allows a negative 32 overflow. Some malloc implementations will return
    # NULL if you give them a number larger than 2^31 (the exact number is
    # implementation dependent). If you were using one such implementation and had
    # this set to False you wouldn't be able to expose an overflow bug because a check
    # for 'did malloc return NULL' would short-circuit any code that would be affected
    # to such a bug. This only applies to Malloc sinks.
    no_negative_overflow: bool = True
    # True indicates do not allow the overflow to be zero in 32 bit space.
    # False allows for zero overflows. Similar to no_negative_overflow, some malloc
    # implementations may return NULL if you ask for size of 0, which wouldn't allow
    # you to reach the code following the malloc.
    # This only applies to Malloc sinks.
    no_zero_overflow: bool = True
    # Whether the app needs to run as root. For the most part we assume
    # you've set the app as setuid, but for some scenarios (like when
    # running the app under gdb) we need to know this to take different
    # measures. Note that if this is set, the client will also be run
    # as root.
    run_as_root: bool = False
    # disable critical bytes mode for this app. In some cases, e.g. string
    # sinks, critical bytes can become a problem so this allows apps to
    # specify that they'd rather be without them.
    disable_critical_bytes: bool = False
    # If present, the server will be run using the ssh AppRunner.
    run_remote: Optional[RunRemoteSpec] = None
    # Bad bytes. A list of ints between 0 and 255. Any byte set here
    # will not be used in generated inputs
    bad_bytes: Optional[List[int]] = None
    # What to use to fill the input file with if we need to programmatically
    # expand it.
    seed_file_filler: str = 'A'
    # If the app uses any libraries whose coverage we want, include a relative
    # path from the executable's directory here. For example, "../lib/libtest.so".
    # Used in pathfinder
    targeted_libraries: List[str] = attr.ib(default=attr.Factory(list))
    # A function to call to fix things up after creating a dummy instance
    # using a precompiled binary (see experiments/initial/get_binary_instance.py
    # for more details). The function will be passed a BuildableAppInstance
    # object (not the generic AppInstance object since those aren't required
    # to have an executable, nor be proper instances).
    # For example, dnsmasq uses it to make sure the target binary is setuid.
    binary_instance_fixup: Optional[Callable[['BuildableAppInstance'], None]] = None


    def for_analysis(app_info: AppInfo,
                     seed_file: str,
                     inst: 'AppInstance',
                    ) -> AppInfoForAnalysis:
        """A proxy method to make it easy to get a *ForAnalysis object from a *Info object"""
        return AppInfoForAnalysis.create(app_info, seed_file, inst)


@dataclass
class ServerTestInfoSpec:
    target_ip: str
    target_port: int
    # 0 for ipv4, 1 for ipv6
    ip_type: Literal[0, 1] = 0
    # How long to sleep after sending the payload before
    # checking for the flag file.
    sleep_after_payload: int = 5


    def payload_cmd_args(self) -> str:
        """Returns a string representing the arguments to the test client program"""
        return "%d %s %d" % (self.ip_type, self.target_ip, self.target_port)


ServerTestInfo = TypedDict('ServerTestInfo',
                           {'client': ServerTestInfoSpec,
                            'reader': ServerTestInfoSpec,
                           }, total=False)
GetFDFn = Callable[['ServerInfoForAnalysis'], Optional[int]]


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class ServerInfo(BaseAppInfo):
    # Some non-obvious differences with AppInfo:
    # - no soft_timeout or hard_timeout members. Instead we have server_wait (see below)

    # The name of the binary. This name will be appended to
    # benchmark-apps:hybrid/apps/self.app_name/instance_name/install/self.exe_folder/
    # to get the full path for the executable
    exe_name: str
    # The name of the client executable. Assumed to be in the same folder as the server
    # app.
    client_exe: str
    # Servers don't have soft_timeout and hard_timeout since:
    # - they need to wait for the client to talk to them
    # - depending on whether you send them bening or malicious traffic they may
    # exit or not after the client is done.
    # So we:
    # - Start the server
    # - Run the client
    # - Once the client exits, if the server is gone, great, otherwise we
    # stop it (the benign case).
    # However, in some cases, there could be a situation where the server
    # should exit but we just didn't wait enough time for it to do so. You
    # can use this attribute to deal with that: If the server is not finished,
    # we will wait this many seconds, and if it's still alive we will
    # kill it. If this attribute is None or doesn't exist, we will just kill
    # the server if it's still running after the client finishes.
    server_wait: int
    # Where a client sends its input when the app runs as a test server.
    # payload_test_info must contain ip_type, target_ip, and target_port.
    # All other fields are optional
    payload_test_info: ServerTestInfo

    # The name of the folder where the app executable is. By default this
    # is bin but you can override it with this parameter.
    exe_folder: str = 'bin'
    # The server command line parameters, Note that we don't feed the generated
    # input files to the server like we do for AppInfo, instead we use
    # the client (see below) for that.
    # This can either be a hardcoded string or a function which gets passed
    # a ServerInfo object and returns the command line parameters to use
    # for that particular instance. See nginx_info for an example on how this
    # is used.
    app_params: Union[Callable[[ts.AppInfoForAnalysisTy], str], str] = ''
    # If True, the program will be run through a shell (see subprocess.Popen
    # documentation for details on this). This allows us you to put shell
    # operations as part of the app_params member, e.g. redirect stdout to
    # /dev/null. See gunzip_info.py for an example
    run_in_shell: bool = False
    # True if this application needs a display server to run. In that case
    # we will launch Xvfb and set up the environment for the app to display
    # itself in there.
    launch_xvfb: bool = False
    # A malloc expression may consist of many operations (height * (width + 7)/8).
    # True indicates only the top level of the expression will be evaluated for an
    # overflow. False indicates in addition to top level, each sublevel will also
    # be evaluated for an overflow. Evaluating each sublevel may take a long time,
    # in which case you'd want to set this to True.
    # Only applies to Malloc sinks.
    overflow_top_level_only: bool = False
    # True indicates do not allow the overflow to be negative in 32 bit space.
    # False allows a negative 32 overflow. Some malloc implementations will return
    # NULL if you give them a number larger than 2^31 (the exact number is
    # implementation dependent). If you were using one such implementation and had
    # this set to False you wouldn't be able to expose an overflow bug because a check
    # for 'did malloc return NULL' would short-circuit any code that would be affected
    # to such a bug. This only applies to Malloc sinks.
    no_negative_overflow: bool = True
    # True indicates do not allow the overflow to be zero in 32 bit space.
    # False allows for zero overflows. Similar to no_negative_overflow, some malloc
    # implementations may return NULL if you ask for size of 0, which wouldn't allow
    # you to reach the code following the malloc.
    # This only applies to Malloc sinks.
    no_zero_overflow: bool = True
    # Whether the app needs to run as root. For the most part we assume
    # you've set the app as setuid, but for some scenarios (like when
    # running the app under gdb) we need to know this to take different
    # measures. Note that if this is set, the client will also be run
    # as root.
    run_as_root: bool = False
    # disable critical bytes mode for this app. In some cases, e.g. string
    # sinks, critical bytes can become a problem so this allows apps to
    # specify that they'd rather be without them.
    disable_critical_bytes: bool = False
    # A list of commands or a callable to run before any execution of
    # the application.
    # For a list of commands example see dlink_dir859_info.py
    # For a callable see dnsmasq_Info.py
    app_setup: Optional[ts.SetupCleanupFn] = None
    # A list of commands or a callable to run after any execution of
    # the application.
    # For a list of commands example see dlink_dir859_info.py
    # For a callable see dnsmasq_Info.py
    app_cleanup: Optional[ts.SetupCleanupFn] = None
    # If present, the server will be run using the ssh AppRunner.
    run_remote: Optional[RunRemoteSpec] = None
    # Bad bytes. A list of ints between 0 and 255. Any byte set here
    # will not be used in generated inputs
    bad_bytes: Optional[List[int]] = None
    # What to use to fill the input file with if we need to programmatically
    # expand it.
    seed_file_filler: str = 'A'
    # If the app uses any libraries whose coverage we want, include a relative
    # path from the executable's directory here. For example, "../lib/libtest.so".
    # Used in pathfinder
    targeted_libraries: List[str] = attr.ib(default=attr.Factory(list))
    # A function to call to fix things up after creating a dummy instance
    # using a precompiled binary (see experiments/initial/get_binary_instance.py
    # for more details). The function will be passed a BuildableAppInstance
    # object (not the generic AppInstance object since those aren't required
    # to have an executable, nor be proper instances).
    # For example, dnsmasq uses it to make sure the target binary is setuid.
    binary_instance_fixup: Optional[Callable[['BuildableAppInstance'], None]] = None

    # command line parameters for the client app. It should have at least a '%s' which
    # will be replaced with a generated input file to send to the server.
    client_params: str = '%s'
    # Optional function to figure out the main file descriptor for an application.
    # See util.app_info.fd_util for all the details. Needed when dealing with
    # loader ROP chains.
    get_fd: Optional[GetFDFn] = None
    # Port number that the app listens on. Required for apps being instrumented
    port: Optional[int] = None


    def for_analysis(app_info: ServerInfo,
                     seed_file: str,
                     inst: 'AppInstance',
                    ) -> ServerInfoForAnalysis:
        """A proxy method to make it easy to get a *ForAnalysis object from a *Info object"""
        return ServerInfoForAnalysis.create(app_info, seed_file, inst)


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class DeviceInfo(BaseAppInfo):
    """Represents an app to be run inside of an emulated IoT device

    The app is assumed to be a server type application which
    will have a separate client that will delive input to it
    """
    # How to run the application inside of the target device
    cmd: str
    arch: Literal['arm', 'mips', 'mipsel']
    endian: Literal['little', 'big']
    # How to run the device using the firmadyne docker AppRunner.
    run_firmadyne_docker: RunFirmadyneDockerSpec
    # The name of the client executable. This is relative to the base instance
    # representing the device in benchmark-apps. If you want to put the client
    # in a subfolder of that, make sure that subfolder is here too.
    client_exe: str
    # Timeouts on server-like apps are different from standalone apps:
    # - they need to wait for the client to talk to them
    # - depending on whether you send them bening or malicious traffic they may
    # exit or not after the client is done.
    # So we:
    # - Start the server inside of the IoT device
    # - Run the client
    # - Once the client exits, if the server is gone, great, otherwise we
    # stop it (the benign case).
    # However, in some cases, there could be a situation where the server
    # should exit but we just didn't wait enough time for it to do so. You
    # can use this attribute to deal with that: If the server is not finished,
    # we will wait this many seconds, and if it's still alive we will
    # kill it. If this attribute is None or doesn't exist, we will just kill
    # the server if it's still running after the client finishes.
    server_wait: int
    # Where a client sends its input when the app runs as a test server.
    # payload_test_info must contain ip_type, target_ip, and target_port.
    # All other fields are optional
    payload_test_info: ServerTestInfo
    # Port number that the app listens on. the instrumentation needs this because
    # it only tains network data coming on a particular port.
    port: int

    # Bad bytes. A list of ints between 0 and 255. Any byte set here
    # will not be used in generated inputs
    bad_bytes: Optional[List[int]] = None

    # XXX: Add parameter to control how long to wait before launching the client?
    # Although perhaps a better approach is to have the client have a loop
    # that sleeps and retries a number of times until it gets a connection or it's
    # time to give up?

    # command line parameters for the client app. It should have at least a '%s' which
    # will be replaced with a generated input file to send to the server.
    client_params: str = '%s'


    def for_analysis(app_info: DeviceInfo,
                     seed_file: str,
                     inst: 'AppInstance',
                    ) -> DeviceInfoForAnalysis:
        """A proxy method to make it easy to get a *ForAnalysis object from a *Info object"""
        return DeviceInfoForAnalysis.create(app_info, seed_file, inst)


def dict_has_valid_inst_id(instance: Any, attribute: Any, value: Mapping[str, Any]) -> None:
    """Make sure we have a mapping with an `inst_id` key having a `str` value

    Since this is expected to be used exclusively by an `attr.ib` validator,
    it's OK to let it explode in case of a missing dictionary key.

    This is because the validator would know we're indeed an invalid dictionary.
    """
    if not isinstance(value["inst_id"], str):  # OK to let it explode on missing key
        raise TypeError("Key `inst_id` must have a value of type `str`.")


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class OSSFuzzInfo(BaseAppInfo):
    """Represents an app to be run using oss-fuzz

    The app is assumed to be standalone to which you pass input files.

    All these are built and run inside of docker containers.
    """
    # In the OSS-Fuzz world, apps are called projects, and each project
    # may have a number of different binaries, which are called fuzzers.
    #
    # BaseAppInfo.app_name corresponds to the oss-fuzz project, and this
    # field corresponds to the fuzzer inside of that project.
    program: str
    # A malloc expression may consist of many operations (height * (width + 7)/8).
    # True indicates only the top level of the expression will be evaluated for an
    # overflow. False indicates in addition to top level, each sublevel will also
    # be evaluated for an overflow. Evaluating each sublevel may take a long time,
    # in which case you'd want to set this to True.
    # Only applies to Malloc sinks.
    overflow_top_level_only: bool = False
    # True indicates do not allow the overflow to be negative in 32 bit space.
    # False allows a negative 32 overflow. Some malloc implementations will return
    # NULL if you give them a number larger than 2^31 (the exact number is
    # implementation dependent). If you were using one such implementation and had
    # this set to False you wouldn't be able to expose an overflow bug because a check
    # for 'did malloc return NULL' would short-circuit any code that would be affected
    # to such a bug. This only applies to Malloc sinks.
    no_negative_overflow: bool = True
    # True indicates do not allow the overflow to be zero in 32 bit space.
    # False allows for zero overflows. Similar to no_negative_overflow, some malloc
    # implementations may return NULL if you ask for size of 0, which wouldn't allow
    # you to reach the code following the malloc.
    # This only applies to Malloc sinks.
    no_zero_overflow: bool = True
    # disable critical bytes mode for this app. In some cases, e.g. string
    # sinks, critical bytes can become a problem so this allows apps to
    # specify that they'd rather be without them.
    disable_critical_bytes: bool = False
    # Bad bytes. A list of ints between 0 and 255. Any byte set here
    # will not be used in generated inputs
    bad_bytes: Optional[List[int]] = None

    # (Required)
    # The inject pipeline uses the following `app_args` key: `inst_id`.
    app_args: Mapping[str, str] = attr.ib(validator=[attr.validators.instance_of(dict),
                                                     dict_has_valid_inst_id])

    # (Required)
    # The scripts (`inject_patch.py`, etc.) need the Python module name as well.
    # Note: the module name looks like `ossfuzz__libtasn1__asn1_decode_simple_ber_fuzzer`
    # for a Python module named `util/app_info/ossfuzz__libtasn1__asn1_decode_simple_ber_fuzzer.py`.
    base_module_name: str

    # Glob pattern to help find seed files for this instance.
    # Looks like "*asn1_decode_simple_ber_fuzzer*.zip".
    seed_path_glob_pattern: str = attr.ib(default="*.zip",
                                          validator=[attr.validators.instance_of(str),
                                                     # Require non-empty glob
                                                     attr.validators.matches_re(r".+")])

    @property
    def inst_id(self) -> str:
        """Convenience property for accessing the required `app_args["inst_id"]` value"""
        return self.app_args["inst_id"]


    def for_analysis(app_info: OSSFuzzInfo,
                     seed_file: str,
                     inst: 'AppInstance',
                    ) -> OSSFuzzInfoForAnalysis:
        """A proxy method to make it easy to get a *ForAnalysis object from a *Info object"""
        return OSSFuzzInfoForAnalysis.create(app_info, seed_file, inst)


# Represents the fields that are common to all *ForAnalysis cleasses (defined below)
@attr.s(auto_attribs=True)
class CommonAnalysisFields:
    seed_file: str
    inst: 'AppInstance'

    file_format: str = attr.ib(init=False)
    # Base string used to name files that are related to the seed_file
    analysis_file_prefix: str = attr.ib(init=False)


    def __attrs_post_init__(self) -> None:
        # If the seed_file path is not absolute, make it point to the file
        # inside of the analysis folder, which is where most of our code
        # assumes seed files live.
        if not os.path.isabs(self.seed_file):
            self.seed_file = os.path.join(self.get_local_analysis_folder(self.inst),
                                          self.seed_file)
        self.file_format = get_file_format(self.seed_file)
        self.analysis_file_prefix = os.path.basename(self.seed_file)


    @staticmethod
    def get_runtime_analysis_folder(inst: 'AppInstance') -> str:
        return os.path.join(inst.get_runtime_base_folder(), ANALYSIS_FOLDER)


    @staticmethod
    def get_local_analysis_folder(inst: 'AppInstance') -> str:
        return os.path.join(inst.get_local_base_folder(), ANALYSIS_FOLDER)


def common_fields_for_analysis(seed_file: str,
                               inst: 'AppInstance',
                              ) -> CommonAnalysisFields:
    """Returns a dict with the fields that are common to all the *ForAnalysis classes"""
    return CommonAnalysisFields(
        # XXX: Fix all the callers that assumed that seed_file is just the filename
        # within the analysis folder, instead of its full path
        #seed_file = os.path.basename(seed_file),
        seed_file = seed_file,
        inst = inst,
    )


# Analysis classes. These add fields that are used by the code that
# wants to analyze a particular seed file.
@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class AppInfoForAnalysis(AppInfo):
    seed_file: str
    inst: 'BuildableAppInstance'

    file_format: str
    analysis_file_prefix: str

    # AppInfo specific fields
    install_path: str = attr.ib(kw_only=True)
    app_path: str = attr.ib(kw_only=True)


    @classmethod
    def create(cls,
               app_info: AppInfo,
               seed_file: str,
               inst: 'AppInstance',
              ) -> AppInfoForAnalysis:
        """Constructs a new AppInfoForAnalysis object using the passed AppInfo object as base"""
        # paranoia
        from comfortutils.testapp import BuildableAppInstance
        if not isinstance(inst, BuildableAppInstance):
            raise ValueError("AppInfo should only be associated with "
                             "BuildableAppInstances. Got %s instead" % type(inst))

        fields = attr.asdict(app_info)
        common_fields = common_fields_for_analysis(seed_file, inst)
        fields.update(attr.asdict(common_fields))

        # AppInfo specific fields
        fields['install_path'] = os.path.normpath(os.path.join(inst.inst_dir,
                                                               'install'))
        fields['app_path'] = os.path.join(fields['install_path'], fields['exe_folder'],
                                          fields['exe_name'])

        return cls(**fields)


    def for_seed_file(self, seed_file: str) -> AppInfoForAnalysis:
        """Makes a copy of this object that operates on the passed seed file"""
        return AppInfoForAnalysis.create(self, seed_file, self.inst)


    def update(self: AppInfoForAnalysis,
               **changes: Any) -> AppInfoForAnalysis:
        """Copy this object and perform changes described in the passed dictionary

        If seed file or inst are modified, we scream, and point people in the
        right direction to change those fields.
        """
        if 'seed_file' in changes:
            raise RuntimeError("Use `for_seed_file` method to change the seed file "
                               "that this object operates on")

        if 'inst' in changes:
            raise RuntimeError("Use `get_info_copy` method to change the instance "
                               "that this object is associated with")

        return super().update(**changes)


    def get_runtime_analysis_folder(self) -> str:
        """Returns the path where the analysis folder will be accessible at runtime"""
        return CommonAnalysisFields.get_runtime_analysis_folder(self.inst)


    def get_local_analysis_folder(self) -> str:
        """Returns the path where the analysis folder is accessible on this machine"""
        return CommonAnalysisFields.get_local_analysis_folder(self.inst)


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class ServerInfoForAnalysis(ServerInfo):
    seed_file: str
    inst: 'BuildableAppInstance'

    file_format: str
    analysis_file_prefix: str

    # ServerInfo specific fields
    install_path: str
    app_path: str
    client_path: str


    @classmethod
    def create(cls,
               app_info: ServerInfo,
               seed_file: str,
               inst: 'AppInstance',
              ) -> ServerInfoForAnalysis:
        """Constructs a new ServerInfoForAnalysis object using the passed ServerInfo object as base"""
        # paranoia
        from comfortutils.testapp import BuildableAppInstance
        if not isinstance(inst, BuildableAppInstance):
            raise ValueError("ServerInfo should only be associated with "
                             "BuildableAppInstances. Got %s instead" % type(inst))

        fields = attr.asdict(app_info)
        common_fields = common_fields_for_analysis(seed_file, inst)
        fields.update(attr.asdict(common_fields))

        # ServerInfo specific fields
        exe_folder = fields['exe_folder']
        fields['install_path'] = os.path.join(inst.get_runtime_base_folder(),
                                              'install')
        fields['app_path'] = os.path.join(fields['install_path'], exe_folder,
                                          fields['exe_name'])
        fields['client_path'] = os.path.join(inst.get_runtime_base_folder(),
                                             'install', exe_folder,
                                             fields['client_exe'])
        return cls(**fields)


    def for_seed_file(self, seed_file: str) -> ServerInfoForAnalysis:
        """Makes a copy of this object that operates on the passed seed file"""
        return ServerInfoForAnalysis.create(self, seed_file, self.inst)


    def update(self: ServerInfoForAnalysis,
               **changes: Any) -> ServerInfoForAnalysis:
        """Copy this object and perform changes described in the passed dictionary

        If seed file or inst are modified, we scream, and point people in the
        right direction to change those fields.
        """
        if 'seed_file' in changes:
            raise RuntimeError("Use `for_seed_file` method to change the seed file "
                               "that this object operates on")

        if 'inst' in changes:
            raise RuntimeError("Use `get_info_copy` method to change the instance "
                               "that this object is associated with")

        return super().update(**changes)


    def get_runtime_analysis_folder(self) -> str:
        """Returns the path where the analysis folder will be accessible at runtime"""
        return CommonAnalysisFields.get_runtime_analysis_folder(self.inst)


    def get_local_analysis_folder(self) -> str:
        """Returns the path where the analysis folder is accessible on this machine"""
        return CommonAnalysisFields.get_local_analysis_folder(self.inst)


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class DeviceInfoForAnalysis(DeviceInfo):
    seed_file: str
    inst: 'DeviceAppInstance'

    file_format: str
    analysis_file_prefix: str

    # DeviceInfo specific fields
    client_path: str


    @classmethod
    def create(cls,
               app_info: DeviceInfo,
               seed_file: str,
               inst: 'AppInstance',
              ) -> DeviceInfoForAnalysis:
        """Constructs a new DeviceInfoForAnalysis object using the passed DeviceInfo object as base"""
        # paranoia
        from comfortutils.testapp.device import DeviceAppInstance
        if not isinstance(inst, DeviceAppInstance):
            raise ValueError("DeviceInfo should only be associated with "
                             "DeviceAppInstances. Got %s instead" % type(inst))

        fields = attr.asdict(app_info)
        common_fields = common_fields_for_analysis(seed_file, inst)
        fields.update(attr.asdict(common_fields))

        # DeviceInfo specific fields
        fields['client_path'] = os.path.join(inst.get_runtime_base_folder(),
                                             fields['client_exe'])

        return cls(**fields)


    def for_seed_file(self, seed_file: str) -> DeviceInfoForAnalysis:
        """Makes a copy of this object that operates on the passed seed file"""
        return DeviceInfoForAnalysis.create(self, seed_file, self.inst)


    def update(self: DeviceInfoForAnalysis,
               **changes: Any) -> DeviceInfoForAnalysis:
        """Copy this object and perform changes described in the passed dictionary

        If seed file or inst are modified, we scream, and point people in the
        right direction to change those fields.
        """
        if 'seed_file' in changes:
            raise RuntimeError("Use `for_seed_file` method to change the seed file "
                               "that this object operates on")

        if 'inst' in changes:
            raise RuntimeError("Use `get_info_copy` method to change the instance "
                               "that this object is associated with")

        return super().update(**changes)


    def get_runtime_analysis_folder(self) -> str:
        """Returns the path where the analysis folder will be accessible at runtime"""
        return CommonAnalysisFields.get_runtime_analysis_folder(self.inst)


    def get_local_analysis_folder(self) -> str:
        """Returns the path where the analysis folder is accessible on this machine"""
        return CommonAnalysisFields.get_local_analysis_folder(self.inst)


@attr.s(auto_attribs=True, kw_only=True, frozen=True, eq=False)
class OSSFuzzInfoForAnalysis(OSSFuzzInfo):
    seed_file: str
    inst: 'OSSFuzzAppInstance'

    file_format: str
    analysis_file_prefix: str


    @property
    def inst_id(self) -> str:
        """Convenience property for accessing the underlying instance's id

        This is needed to override the base OSSFuzzAppInfo inst_id property
        which is just a string in the app_args field, whereas here we want
        that property to be based on the underlying instance: otherwise
        we may switch the instance and users of the property will still be
        using the old id
        """
        return self.inst.inst_id


    @classmethod
    def create(cls,
               app_info: OSSFuzzInfo,
               seed_file: str,
               inst: 'AppInstance',
              ) -> OSSFuzzInfoForAnalysis:
        """Constructs a new OSSFuzzInfoForAnalysis object using the passed OSSFuzzInfo object as base"""
        # circular import hell
        # we need this because we're accessing OSSFuzzAppInstance specific fields below
        from comfortutils.testapp import OSSFuzzAppInstance
        if not isinstance(inst, OSSFuzzAppInstance):
            raise TypeError("OSSFuzzInfo should only be associated with "
                            "OSSFuzzAppInstances. Got %s instead" % type(inst))

        fields = attr.asdict(app_info)
        common_fields = common_fields_for_analysis(seed_file, inst)
        fields.update(attr.asdict(common_fields))
        # XXX: Is this description still accurate? As in, do the other *Info objects
        # assume that the seed file is in the analysis folder?
        # In oss-fuzz land the local instance folder is synced with the
        # remote oss-fuzz one. If the instance hasn't been compiled yet,
        # then any changes we make locally will be overwritten once
        # the instance is compiled and synced over. To work around this,
        # we deviate from the usual convention of assuming that the
        # seed file is in the analysis folder in the instance, and
        # instead we save the actual path to the seed file that we're
        # processing.
        fields['seed_file'] = seed_file

        # Update the inst-id in app_args to match the passed instance.
        # XXX: I wonder if maybe it would be better to delete it?
        fields['app_args']['inst_id'] = inst.inst_id

        return cls(**fields)


    def for_seed_file(self, seed_file: str) -> OSSFuzzInfoForAnalysis:
        """Makes a copy of this object that operates on the passed seed file"""
        return OSSFuzzInfoForAnalysis.create(self, seed_file, self.inst)


    def update(self: OSSFuzzInfoForAnalysis,
               **changes: Any) -> OSSFuzzInfoForAnalysis:
        """Copy this object and perform changes described in the passed dictionary

        If seed file or inst are modified, we scream, and point people in the
        right direction to change those fields.
        """
        if 'seed_file' in changes:
            raise RuntimeError("Use `for_seed_file` method to change the seed file "
                               "that this object operates on")

        if 'inst' in changes:
            raise RuntimeError("Use `get_info_copy` method to change the instance "
                               "that this object is associated with")

        return super().update(**changes)


    def get_runtime_analysis_folder(self) -> str:
        """Returns the path where the analysis folder will be accessible at runtime"""
        return CommonAnalysisFields.get_runtime_analysis_folder(self.inst)


    def get_local_analysis_folder(self) -> str:
        """Returns the path where the analysis folder is accessible on this machine"""
        return CommonAnalysisFields.get_local_analysis_folder(self.inst)


def is_buildable(info: ts.AppInfoTy) -> TypeGuard[ts.BuildableInfoTy]:
    """Checks whether the passed app info object can be built from source"""
    return not isinstance(info, DeviceInfo)


def is_buildable_for_analysis(info: ts.AppInfoForAnalysisTy
                             ) -> TypeGuard[ts.BuildableInfoForAnalysisTy]:
    """Checks whether the passed app info object can be built from source"""
    return not isinstance(info, DeviceInfoForAnalysis)


def is_locally_buildable(info: ts.AppInfoTy) -> TypeGuard[ts.LocallyBuildableInfoTy]:
    """Checks whether the passed app info object can be built from source *locally*"""
    return isinstance(info, (AppInfo, ServerInfo))


def is_locally_buildable_for_analysis(info: ts.AppInfoForAnalysisTy
                                     ) -> TypeGuard[ts.LocallyBuildableInfoForAnalysisTy]:
    """Checks whether the passed app info object can be built from source *locally*"""
    return isinstance(info, (AppInfoForAnalysis, ServerInfoForAnalysis))


def is_app_or_server_info(info: ts.AppInfoTy) -> TypeGuard[ts.AppOrServerInfoTy]:
    """Checks whether the passed app info object is an AppInfo or ServerInfo"""
    return isinstance(info, (AppInfo, ServerInfo))


def is_app_or_server_info_for_analysis(info: ts.AppInfoForAnalysisTy
                                      ) -> TypeGuard[ts.AppOrServerInfoForAnalysisTy]:
    """Checks whether the passed app info object is an AppInfo or ServerInfo"""
    return isinstance(info, (AppInfoForAnalysis, ServerInfoForAnalysis))


def is_server_like_info(info: ts.AppInfoTy) -> TypeGuard[ts.ServerLikeInfoTy]:
    """Checks whether the passed app info object is a client/server-type of app

    ie. there's a server program that's run first, then a separate client program
    that is given the input that we're interested in analysis, and sends it to
    the server (usually over the network).
    """
    return isinstance(info, (ServerInfo, DeviceInfo))


def is_server_like_info_for_analysis(info: ts.AppInfoForAnalysisTy
                                    ) -> TypeGuard[ts.ServerLikeInfoForAnalysisTy]:
    """Checks whether the passed app info object is a client/server-type of app

    ie. there's a server program that's run first, then a separate client program
    that is given the input that we're interested in analysis, and sends it to
    the server (usually over the network).
    """
    return isinstance(info, (ServerInfoForAnalysis, DeviceInfoForAnalysis))


def get_info_constructor(target: str) -> AppInfoConstructor:
    """Finds the function to create an AppInfo object in the passed target

    target is a string representing a module in utils.app_info, e.g
    cwebp_info. The function to create the AppInfo should be called `get_app_info`.

    if something goes wrong, an exception is thrown.
    """
    logger = ac2_logging.logger("app_info_util")

    # An imported diode bundle of that name takes precedence over a module.
    from diode import bundle
    if bundle.find(target):
        logger.debug("Using diode bundle for %s", target)
        return bundle.info_constructor(target)

    import_path = f"util.app_info.{target}"

    logger.debug("Getting info class for %s using path %s", target, import_path)

    try:
        target_mod = importlib.import_module(import_path)
    except Exception:
        logger.exception("Couldn't import target app_info module %s", target)
        raise

    # Grab the class object from the module which has the right
    # name
    constructor_name = "get_app_info"
    search_fn = lambda obj: isfunction(obj) and obj.__name__ == constructor_name
    functions = getmembers(target_mod, search_fn)
    if not functions:
        raise RuntimeError("Couldn't find constructor function %s in module %s" %
                           (constructor_name, target))

    if len(functions) != 1:
        raise ValueError("Found too many app_info constructors named %s in module %s" %
                         (constructor_name, import_path))

    # getmembers returns a list of tuples where the first element is the name of
    # the object and the 2nd the object itself
    return cast(AppInfoConstructor, functions[0][1])


def parse_app_info_args(args: Optional[str]) -> Dict[str, str]:
    """converts a key1=value1,key2=value2,... string into a dict

    the returned dict can be used as a **kwargs in a function call

    useful to use in argparse as the 'type' of an argument, like:
        parser.add_argument('--app-args', type=parse_app_info_args,
                            help="Extra arguments to the app_info constructor. Pass as "
                                 "key=value separated by commas, e.g."
                                 "--app-params=version=0.6.0'")
    """
    if not args:
        return {}
    args = args.split(',')
    args = [(arg.split('=')) for arg in args]
    args = cast(List[Tuple[str, str]], args)
    return dict(args)


def get_app_info(app: str,
                 app_args: Dict[str, str],
                 logger: ts.Logger) -> ts.AppInfoTy:
    """Returns an app_info object for the passed app

    app is the name of an app_info module/class.

    app_args is a dictionary with extra arguments for the app_info
    constructor. you can use parse_app_info_args to convert a string
    of key1=value1,key2=value2 to the dict we require.

    If something goes wrong, None is returned
    """
    constructor = get_info_constructor(app)

    logger.debug("Using constructor %s for app %s", constructor, app)

    info = constructor(app_args)
    return info


def make_setuid(inst: 'BuildableAppInstance') -> None:
    """Makes the executable for the passed instance setuid

    An exception will be raised if this fails
    """
    logger = ac2_logging.logger("app_info_util")

    logger.debug("Making executable %s be setuid", inst.executable)
    owned_by_root_cmd = ("sudo chown root:root %s" % inst.executable).split()
    try:
        subprocess.run(owned_by_root_cmd, check=True)
    except Exception:
        logger.exception("Couldn't make %s be owned by root", inst.executable)
        raise

    setuid_cmd = ("sudo chmod 4755 %s" % inst.executable).split()
    try:
        subprocess.run(setuid_cmd, check=True)
    except Exception:
        logger.exception("Couldn't make %s be setuid", inst.executable)
        raise
