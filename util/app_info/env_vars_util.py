import os
from collections import defaultdict

from typing import Dict

import util.types as ts
from util.app_info.app_info_util import (
    EnvVars,
    DeviceInfoForAnalysis,
    OSSFuzzInfoForAnalysis,
)


class EnvVarsManager(object):
    """A functor to support overriding environment vars for AppInfo objects

    For some scenarios we need to add (push) environment variables temporarily
    into AppInfo objects so that other parts of the code (e.g. runner_util) will
    use them.

    With the ability to have environment variables be generated programmatically
    we couldn't simply a) save the statically defined env_vars b) add the ones
    we wanted c) remove the ones we added.

    So instead, this object is used to transparently allow code to push and pop
    (reset) environment variables that should be applied whenever anyone requests
    the variables for a particular AppInfo object.

    We have an internal map of AppInfo objects to any extra variables that
    have been pushed to it, and when parts of the code call get_env_vars to
    request the variables we transparently apply those.
    """
    pushed_vars = defaultdict(dict)   #type: Dict[ts.AppInfoForAnalysisTy, EnvVars]


    @classmethod
    def get_env_vars(cls, info):
        #type: (ts.AppInfoForAnalysisTy) -> EnvVars
        """Returns the environment variables to use when running the passed app
        """
        if callable(info.env_vars):
            env_vars = info.env_vars(info)
        else:
            # Make a copy of the original dictionary so we don't modify
            # it when we call update()
            env_vars = dict(info.env_vars)

        env_vars.update(cls.pushed_vars[info])
        return env_vars


    @classmethod
    def push_env_vars(cls, info, extra_vars):
        #type: (ts.AppInfoForAnalysisTy, EnvVars) -> None
        # We want the extra vars to be able to override the ones set
        # by the AppInfo.
        cls.pushed_vars[info].update(extra_vars)


    @classmethod
    def reset_env_vars(cls, info):
        #type: (ts.AppInfoForAnalysisTy) -> None
        del cls.pushed_vars[info]


get_env_vars = EnvVarsManager.get_env_vars
push_env_vars = EnvVarsManager.push_env_vars
reset_env_vars = EnvVarsManager.reset_env_vars


def ld_library_path_env_var(info):
    #type: (ts.AppInfoForAnalysisTy) -> EnvVars
    """Generate a env_vars dict with LD_LIBRARY_PATH

    Generic function that AppInfo objects can use if they need to
    set LD_LIBRARY_PATH pointing to their install/lib folder.

    To use just set:
      self.env_vars = ld_library_path_env_var
    """
    if isinstance(info, (DeviceInfoForAnalysis, OSSFuzzInfoForAnalysis)):
        raise NotImplementedError("Unsupported AppInfo object: %s" % type(info))

    install_lib = os.path.join(info.install_path, 'lib')
    return {'LD_LIBRARY_PATH': install_lib}
