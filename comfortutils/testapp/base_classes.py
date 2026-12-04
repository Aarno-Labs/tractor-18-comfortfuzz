from __future__ import annotations

from typing import Optional
from typing_extensions import Protocol

import util.types as ts

BASE_APP_INSTANCE = 'base'
DEFAULT_APP_INSTANCE = 'default'


class AppInstance(Protocol):
    # This is normally the name of the folder (not the full path tho)
    # for this instance. e.g. if the instance is at
    #   `$APP_HOME/memcpy_overflow/__asan_bug_checker`
    # then `inst_id` is `__asan_bug_checker`.
    inst_id: str
    # The full path to the folder containing this instance
    inst_dir: str
    # The TestApp that owns us
    test_app: TestApp

    def __init__(self,
                 app: TestApp,
                 inst_id: str,
                 runner: Optional[str] = None,
                 unpack: bool = True,
                ) -> None: ...

    # Make a copy of this AppInstance with the passed id and runner
    def copy_to(self,
                dest_id: str,
                runner: Optional[str] = None,
               ) -> AppInstance: ...

    # Build the AppInstance.
    # Return 0 if all goes well, the exit code of the build process if
    # the build fails, or -1 if the build didn't fail but we can't find
    # the built executable.
    # XXX: The do_compilation_database argument here is weird since it only applies
    # to LLVM-based things, but I tried using
    #   **kwargs: Any
    # and mypy got mad:
    #   Signature of "build" incompatible with supertype "AppInstance"
    def build(self,
              quiet: bool = False,
              do_compilation_database: bool = False,
             ) -> int: ...

    # Returns the path to the folder containing the instance locally
    def get_local_base_folder(self) -> str: ...

    # Returns the path to the folder containing the instance wherever
    # it's being run.
    def get_runtime_base_folder(self) -> str: ...

    def convert_path(self,
                     incoming_path: str,
                     src_inst: Optional[AppInstance] = None,
                    ) -> Optional[str]: ...

    # Makes the instance file located at path available at local_path.
    # Both are absolute paths, as understood by the instance.
    # If something goes wrong raise an exception
    def read_file(self,
                  path: str,
                  local_path: str,
                 ) -> None: ...

    # Copies the file located at local_path to the instance under path
    # Both are absolute paths, as understood by the instance.
    # If something goes wrong raise an exception
    def write_file(self,
                   path: str,
                   local_path: str,
                  ) -> None: ...


    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(inst_id={self.inst_id})"


class TestApp(Protocol):
    app_id: str

    def __init__(self, info: ts.AppInfoTy) -> None: ...
    def get_default_instance(self, runner: Optional[str] = None) -> AppInstance: ...
    def get_default_instance_path(self) -> str:  ...
    def has_instance(self, inst_id: str) -> bool: ...
    def remove_instance(self, inst_id: str) -> None: ...
    def get_instance(self,
                     inst_id: str,
                     runner: Optional[str] = None
                    ) -> AppInstance: ...
    def get_new_instance(self, runner: Optional[str] = None) -> AppInstance: ...
    def get_instance_dir(self, inst_id: str) -> str: ...
