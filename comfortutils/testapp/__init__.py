#!/usr/bin/env python

import subprocess

from .base_classes import *

from .buildable import (
    BuildableAppInstance,
    BuildableTestApp,
    RemoteBuildableAppInstance,
    RemoteBuildableTestApp,
)
from typing import TYPE_CHECKING

# Device and OSS-Fuzz apps are imported only when one is used.
if TYPE_CHECKING:
    from .device import DeviceAppInstance, DeviceTestApp
    from .ossfuzz import OSSFuzzAppInstance, OSSFuzzTestApp

from util.app_info.app_info_util import (
    AppInfo,
    ServerInfo,
    DeviceInfo,
    OSSFuzzInfo,
)
import util.types as ts


def get_test_app(info: ts.AppInfoTy) -> TestApp:
    """Returns a TestApp object appropriate for the passed app info object"""
    # Current implementation rules say that all AppInfo and ServerInfos
    # can be built from source, while DeviceInfos can't. It's weird
    # but that's the way the world is right now.
    if isinstance(info, (AppInfo, ServerInfo)):
        if getattr(info, 'run_remote', None):
            return RemoteBuildableTestApp(info)
        return BuildableTestApp(info)

    if isinstance(info, DeviceInfo):
        from .device import DeviceTestApp
        return DeviceTestApp(info)

    if isinstance(info, OSSFuzzInfo):
        from .ossfuzz import OSSFuzzTestApp
        return OSSFuzzTestApp(info)

    raise NotImplementedError("Don't know how to spawn a TestApp for app info of type %s" %
                              type(info))

def get_bc(path: str) -> str:
    """Given an executable at <path> compiled with gllvm, create
       a bytecode file for it at <path>.bc"""
    subprocess.check_call(["get-bc", path])
    return path + ".bc"
