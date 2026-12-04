import os
import copy

import z3

import ac2_logging

from util.app_info.app_info_util import (
    ANALYSIS_FOLDER,
    AppInfo,
    AppInfoForAnalysis,
    ServerInfo,
    ServerInfoForAnalysis,
    DeviceInfo,
    DeviceInfoForAnalysis,
    OSSFuzzInfo,
    OSSFuzzInfoForAnalysis,
)
from util.utils import get_file_format
from util.file_mutators import FileMutatorRaw

from comfortutils.testapp import (
    AppInstance,
    get_test_app,
)
from typing import (
    Dict, Optional, Mapping, Union, Type, overload, cast,
)
import util.types as ts
import util.generics as gs


def get_solution_translator(info):
    #type: (ts.AppInfoForAnalysisTy) -> ts.SolutionTranslator
    return RawSolutionTranslator()


def get_file_mutator(info):
    #type: (ts.AppInfoTy) -> ts.FileMutator
    return FileMutatorRaw(info)


class RawSolutionTranslator(object):
    @overload
    def translate(self, z3_solution):
        #type: (z3.ModelRef) -> ts.Assignment
        pass

    @overload
    def translate(self, z3_solution):
        #type: (None) -> None
        pass

    def translate(self, z3_solution):
        #type: (Optional[z3.ModelRef]) -> Optional[ts.Assignment]
        """
        Convert a Z3 model into our solution
        """
        if z3_solution is None:
            return None

        our_solution = {} #type: ts.Assignment

        for variable in z3_solution.decls():
            if variable.arity() > 0:
                # Not an input variable: z3 adds function interpretations to a
                # model (fp.to_sbv, fp.to_ubv for unspecified float-to-int
                # conversions), and they carry no input bytes.
                continue
            assignment = z3_solution[variable]
            var_name = variable.name()
            if hasattr(assignment, 'as_long'):
                our_solution[var_name] = assignment.as_long()
            else:
                raise NotImplementedError("Unsupported z3 value, "
                                          "don't know how to translate: %r" %
                                          dir(assignment))

        assert(our_solution)
        return our_solution


def get_app_default_dir(info: ts.AppInfoTy) -> str:
    """Returns the path to the default instance for the passed app"""
    app = get_test_app(info)
    return app.get_default_instance_path()


def get_app_default_analysis_dir(info: ts.AppInfoTy) -> str:
    """Returns the default dir for analysis file for the passed app
    """
    return os.path.join(get_app_default_dir(info), ANALYSIS_FOLDER)


@overload
def add_standard_analysis(info: AppInfo,
                          seed_file: str,
                          inst: Optional[AppInstance] = None,
                         ) -> AppInfoForAnalysis: ...

@overload
def add_standard_analysis(info: ServerInfo,
                          seed_file: str,
                          inst: Optional[AppInstance] = None,
                         ) -> ServerInfoForAnalysis: ...

@overload
def add_standard_analysis(info: DeviceInfo,
                          seed_file: str,
                          inst: Optional[AppInstance] = None,
                         ) -> DeviceInfoForAnalysis: ...

@overload
def add_standard_analysis(info: OSSFuzzInfo,
                          seed_file: str,
                          inst: Optional[AppInstance] = None,
                         ) -> OSSFuzzInfoForAnalysis: ...

def add_standard_analysis(info: ts.AppInfoTy,
                          seed_file: str,
                          inst: Optional[AppInstance] = None,
                         ) -> ts.AppInfoForAnalysisTy:
    """Fills in fields for doing analysis in the passed app_info structure.

    If inst is None, we will use the default instance for the corresponding TestApp.

    Returns a new object with the extra fields. The passed in object is unotuched.
    """
    if inst is None:
        app = get_test_app(info)
        inst = app.get_default_instance()

    return info.for_analysis(seed_file, inst)


#def get_info_for_folder(info: gs.Gen_AppInfoForAnalysisTy,
#                        folder: str
#                       ) -> gs.Gen_AppInfoForAnalysisTy:
#    """Get a copy of the passed app_info object that can operate on the passed folder
#
#    In general you should use get_info_copy with an AppInstance object. However,
#    for remote situations where we can't get AppInstances then we have to call into here.
#
#    Some of the AppRunners use this method in `stage_instance` so that the client
#    path points to the remote folder where the client is instead of the local
#    path.
#
#    The original info object is untouched.
#    """
#    def verify_env_vars(info: ts.AppInfoForAnalysisTy) -> None:
#        """Checks that the env vars for the passed appinfo don't hardcode any instance paths
#
#        I did it as a nested function to make typing easier :-)
#        """
#        if callable(info.env_vars):
#            return
#
#        # Paranoia check: env_vars shouldn't be hardcoding any instance
#        # paths. If they are, raise an Exception so they're fixed to use
#        # a callable
#        for var, value in info.env_vars.items():
#            if info.app_instance_dir in value:
#                raise ValueError("Found hardcoded instance path in environment "
#                                 "variable %s. Don't do this, use a callable "
#                                 "for the env vars instead which generates the "
#                                 "path based on the instance associated with the "
#                                 "AppInfo object. Path is %s" % (var, value))
#
#    # This is not supported at the moment because OOSFuzzInfo.for_analysis wants
#    # an AppInstance, not folders. In theory we could support this by copying
#    # the info from the incoming info object, but that seems a bit sketchy?
#    # Thankfully at the moment this is not a path that's required for oss-fuzz
#    # so we can leave as-is until needed.
#    # The isinstance checks didn't appease mypy who kept thinking that
#    # info could be an OSSFuzzInfo* object. The only way I found for that to work
#    # was to convert it to a non-generic type :shrugh:
#    non_generic_info = cast(ts.AppInfoForAnalysisTy, info)
#    if isinstance(non_generic_info, OSSFuzzInfo):
#        raise NotImplementedError("OSSFuzzAppInfos are not supported, sorry")
#
#    app_analysis_dir = os.path.join(folder, ANALYSIS_FOLDER)
#
#    new_info = non_generic_info.for_analysis(info.seed_file, folder, app_analysis_dir)
#    verify_env_vars(new_info)
#    # See comments in get_info_copy for an explanation of this cast
#    return cast(gs.Gen_AppInfoForAnalysisTy, new_info)


def get_info_copy(info: gs.Gen_AppInfoForAnalysisTy,
                  inst: AppInstance
                 ) -> gs.Gen_AppInfoForAnalysisTy:
    """Get a copy of the passed app_info object that can operate on the passed app instance

    The original info object is untouched.
    """
    # mypy gets mad about going from a generic type to the overload type.
    # the problem appears to be because our generic type is "bound" but
    # i don't fully understand it 100%. A discussion on the issue can be
    # found on this mypy bug report that Eli opened:
    # https://github.com/python/mypy/issues/10691
    # However, since we know this is correct, we just cast our way out
    # of trouble
    non_generic_info = cast(ts.AppInfoForAnalysisTy, info)
    new_info = add_standard_analysis(non_generic_info, info.seed_file, inst)
    return cast(gs.Gen_AppInfoForAnalysisTy, new_info)
