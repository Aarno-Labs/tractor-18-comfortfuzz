#!/usr/bin/env python
"""Module that defines a class to build benchmark-apps applications using make"""

import sys
import os
import subprocess

from typing import Optional

import ac2_logging


class MakeBuilder(object):
    # If you don't want parallel builds (or you don't want to use all your
    # cpus) change this
    MAKE = "make -j$(nproc)"
    # The command to use if we want to generate a compilation database for clang
    # bear comes from https://github.com/rizsotto/Bear/ and the install
    # script should've apt-get'ed it for you
    COMPILATION_DB_CMD = "bear"

    RUNNER_VAR = 'COMFORT_RUNNER'

    """Class that knows how to build apps to run with make"""
    def __init__(self, inst_dir, runner=None):
        #type: (str, Optional[str]) -> None
        """Constructor

        - inst_dir is the folder for the instance that we will build
        - if runner is not None it should be a string with the
          runner that you want to target for this instance (e.g. 'none' or
          'asan').
        """
        self.inst_dir = inst_dir
        self.runner = runner

    def _doit(self, target, quiet, make_cmd=None):
        #type: (str, bool, Optional[str]) -> int
        """Run 'make target'

        You can override the command use to make with make_cmd. Otherwise
        we will use MakeBuilder.MAKE

        Returns the exit code of the make invocation.
        """
        if self.RUNNER_VAR not in os.environ:
            raise Exception("Cannot run make without COMFORT_RUNNER having been defined")

        if self.runner is not None:
            ac2_logging.logger("testapp").trace("Overriding runner to be %s", self.runner)
            orig_runner = os.environ[self.RUNNER_VAR]
            os.environ[self.RUNNER_VAR] = self.runner

        old_dir = os.getcwd()
        os.chdir(self.inst_dir)

        if make_cmd:
            cmd = "%s %s" % (make_cmd, target)
        else:
            cmd = "%s %s" % (MakeBuilder.MAKE, target)

        stdout = None
        stderr = None
        if quiet:
            stdout = open(os.devnull, "w")
            stderr = subprocess.PIPE

        p = subprocess.Popen(cmd, shell=True, env=os.environ, stdout=stdout, stderr=stderr)
        (_, stderr) = p.communicate()

        retval = p.returncode #type: int
        if stderr:
            # If the program failed, print out stderr
            # if retval or True:  # XXX DEBUG: always print stderr
            if retval:
                # If we want to write binary data to stderr, we should
                # write directly to the buffer: https://docs.python.org/3/library/sys.html#sys.stderr
                # XXX: this is kinda jenk -- find a different way?
                sys.stderr.buffer.write(stderr)

        if stdout:
            stdout.close()

        os.chdir(old_dir)

        # restore runner if needed
        if self.runner is not None:
            os.environ[self.RUNNER_VAR] = orig_runner

        return retval

    def unpack(self, quiet=True):
        #type: (bool) -> int
        """Unpack the test app and its dependencies

        Assumes its Makefile defined an 'unpack' target"""
        return self._doit("unpack", quiet)

    def clean(self):
        #type: () -> int
        """Build the test app from source."""
        return self._doit("clean", True)

    def build(self, quiet=False, do_compilation_database=False):
        #type: (bool, bool) -> int
        """Build the test app from source.

        If do_compilation_database is True, we will use 'bear' to wrap
        around make and generate a compilation database that clang
        can use later on. The compilation database will be at the top
        of the instance folder, and called compile_commands.json
        """
        if do_compilation_database:
            make_cmd = "%s -- %s" % (MakeBuilder.COMPILATION_DB_CMD, MakeBuilder.MAKE) #type:Optional[str]
        else:
            make_cmd = None

        return self._doit("", quiet, make_cmd=make_cmd)



