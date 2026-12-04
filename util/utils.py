"""functions that are useful for comfortfuzz"""
from __future__ import annotations

import os
import sys
import importlib
import re
from io import StringIO
import contextlib

from typing import (
    Type, List, Set,
    Callable, Tuple, Union, Mapping, Iterable,
    Optional, Iterator
)

import ac2_logging
import util.types as ts

hex_regex = r'\(0x[\dabcdef]{7}\)'


def get_tracked_bytes_from_file(sag_file_path):
    tracked_bytes_start = "#[TS]:"

    with open(sag_file_path, 'r') as cb_file:
        # search for the begining of the critical bytes list
        line = cb_file.readline()
        while line != "" and not line.startswith(tracked_bytes_start):
            line = cb_file.readline()

        if not line or line == "":
            raise Exception("Tracked bytes not specified [%s] in [%s]" %
                            (tracked_bytes_start, sag_file_path))

        colon_split = line.split(':')

        numbers_str = colon_split[1]

        numbers = [int(x) for x in numbers_str.split(',')]

        return numbers


def cleanup_files(file_list):
    #type: (List[Tuple[int, str]]) -> None
    """Cleans up temporary files in the passed list

    The list consists of tuple (file_descriptor, filename) like returned
    by tempfile.mkstemp.

    If you don't want files to be removed, set the environment variable
    DONT_REMOVE_FILES (the value doesn't matter).
    """
    remove_files = True
    if os.getenv('DONT_REMOVE_FILES'):
        remove_files = False

    if not remove_files:
        ac2_logging.logger("utils").debug("Skipping removal of tmp files")

    # Iterate through temporary files and remove them from system
    # We always close the file handles to avoid running out of
    # file descriptors.
    for f in file_list:
        os.close(f[0])
        if remove_files:
            os.remove(f[1])

class RunnerChooser(object):
    """Static class that wraps the logic for which runner we want to use"""
    RUNNER_ENV_VAR = "COMFORT_RUNNER"

    # We could do this as an enum, but we'd have to figure
    # out where to put RUNNER_ENV_VAR
    DFSAN = 1


    @classmethod
    def get_runner_name(cls: Type["RunnerChooser"]) -> str:
        """Returns the name of the runner set up in the environment

        Raises an exception if no runner is set up
        """
        runner_name = os.getenv(cls.RUNNER_ENV_VAR)
        if not runner_name:
            raise Exception("No runner has been chosen. Make sure you set the "
                            "%s environment variable" % cls.RUNNER_ENV_VAR)

        return runner_name


    @classmethod
    def which_runner(cls: Type["RunnerChooser"],
                     override_runner: Optional[str] = None,
                    ) -> int:
        """Returns which runner should be used

        This is normally setup in the current environment, but you can pass a
        string in override_runner which will be used instead.

        If something goes wrong an exception is raised.
        """
        runner_choice = override_runner if override_runner is not None else cls.get_runner_name()
        if runner_choice == "dfsan":
            return cls.DFSAN
        else:
            raise NotImplementedError("Invalid runner '%s' chosen in %s environment "
                                      "variable" % (runner_choice, cls.RUNNER_ENV_VAR))


    @classmethod
    def using_dfsan(cls: Type["RunnerChooser"],
                    override_runner: Optional[str] = None,
                   ) -> bool:
        """Returns whether the environment has been set up to run with dfsan

        If override_runner is not None, that value is used instead of querying the
        environment
        """
        return cls.which_runner(override_runner) == cls.DFSAN


    @classmethod
    def choose(cls: Type["RunnerChooser"],
               choices: Mapping[int, ts.T],
               override_runner: Optional[str] = None,
              ) -> ts.T:
        """Returns the right choice for the currently selected runner

        choices is a dict mapping known runners (see static members of this class
        like DFSAN) to what should be returned if that runner is currently
        chosen.

        if the configured runner is not in choices an exception is raised.

        e.g.
        RunnerChooser.choose({RunnerChooser.DFSAN: "DFsan!",})

        If override_runner is not None we use that instead of calling which_runner()
        to find out the currently configured runner. This is useful when the runner
        to use is not part of the environment, but instead a configuration parameter
        (e.g. see run_e2e.py).
        """
        runner_choice = cls.which_runner(override_runner)
        if runner_choice not in choices:
            raise NotImplementedError("Configured runner %s is not a viable choice: %s" %
                                      (runner_choice, choices.keys()))

        return choices[runner_choice]


def get_file_format(fn):
    #type: (str) -> str
    """Returns the file format for the passed file

    At this point the format of a file is just its extension without
    the '.'

    If something goes wrong an exception may be raised. If the file
    has no format, an empty string will be returned
    """
    fmt = os.path.splitext(fn)[1]
    return fmt.replace(os.path.extsep, '')


# XXX: When we upgrade to python 3, consider using
# https://docs.python.org/3.5/library/stdtypes.html#ranges
class Range(object):
    """Inclusive range of ints"""
    def __init__(self, start, stop):
        #type: (int, int) -> None
        """Init"""
        self.start = start
        self.stop = stop


    def __str__(self):
        return "(%d-%d)" % (self.start, self.stop)


    def contains(self, n):
        #type: (int) -> bool
        """Does range contain n?"""
        return self.start <= n <= self.stop


    def without_val(self, n):
        #type: (int) -> Tuple[Range, Range]
        """Return two Ranges which represent this range without n.
        N must be within this range or an exception will be thrown"""
        if not self.contains(n):
            raise ValueError("Calling split with n not in range. "
                             "start = %d, stop = %d, n = %d" % \
                             (self.start, self.stop, n))
        return (Range(self.start, n - 1), Range(n + 1, self.stop))


def first_match(iterable, predicate):
    #type: (Iterable[ts.T], Callable[[ts.T], bool]) -> Optional[int]
    """Return the index of the first entry in iterable that satisfies
    predicate, or None if none is found"""
    try:
        return next(idx for idx, n in enumerate(iterable) if predicate(n))
    except StopIteration:
        return None


def find_int_in_output(output):
    #type: (bytes) -> Optional[int]
    """Parses the passed string looking for a line with a single integer in it"""
    for line in output.splitlines():
        try:
            return int(line)
        except ValueError:
            continue

    return None


def encode(stream: Union[bytes, str, int]) -> bytes:
    """Take an int, bytes, or string, and transate them to bytes"""
    if isinstance(stream, str):
        return stream.encode()
    elif isinstance(stream, int):
        return b"%d" % stream
    else:
        return stream


def to_bytes(s: Union[str, bytes]) -> bytes:
    """A simplified version of `encode`"""
    if isinstance(s, bytes):
        return s
    return s.encode()


def decode(stream):
    #type: (Union[bytes, str]) -> str
    """Take bytes and translate them into human-readable utf-8

    If the bytes contain invalid characters, they will be backslash-excaped
    instead of throwing an error
    """
    if isinstance(stream, bytes):
        return stream.decode('utf-8', 'backslashreplace')
    else:
        return stream


BYTE_OFFSET_TMPL = "**value_0_0x%x_0x%x_%s"

def raw_byte_prefix(name: str) -> bool:
    return name.startswith("**value_")

def get_raw_byte_info(name: str) -> ts.RawByteInfo:
    BYTE_OFFSET_RE = re.compile(r'\*\*value_.*'
                                r'_(?P<start>0x[0-9A-Fa-f]+)'
                                r'_(?P<end>0x[0-9A-Fa-f]+)'
                                r'_(?P<endiannes>\w+)')
    matched = BYTE_OFFSET_RE.match(name)
    if not matched:
        raise ValueError("Invalid variable name '%s'" % name)

    start = int(matched.group('start'), 0)
    end = int(matched.group('end'), 0)
    endiannes = matched.group('endiannes')

    return {'start': start,
            'end': end,
            'endiannes': endiannes}


def get_offset_bytes_for_value(name: str, value: int) \
    -> Iterator[Tuple[int, int]]:
    """Decompose a z3 variable assignment into its component bytes

    - Name is the name of a z3 variable (**value_0_0x0_0x0_little)
    - value is the number that said variable is set to in a specific
      solution

    Returns a list of (offset_into_the_file, byte_value) pairs.

    Example 1:
      - name = **value_0_0x0_0x0_little
      - value = 0x50
      - return [(0x0, 0x50)]

    Example 2:
      - name = **value_4_0x10_0x13_little
      - value = 0xdeadbeef
      - return [(0x13, 0xef), (0x12, 0xbe), (0x11, 0xad), (0x10, 0xde)]
    """
    info = get_raw_byte_info(name)
    start_offset = info['start']
    stop_offset = info['end']
    byte_mask = 0xFF

    # Need to write multi-byte fields correctly depending on
    # whether they're little or big endian
    if 'little' in name:
        position = start_offset
        while position < stop_offset + 1:
            byte_value = byte_mask & value
            yield(position, byte_value)
            position += 1
            value = value >> 8
    else:
        position = stop_offset
        while position >= start_offset:
            byte_value = byte_mask & value
            yield(position, byte_value)
            position -= 1
            value = value >> 8


@contextlib.contextmanager
def capture_stdout():
    """Capture the output to stdout for any code running within the with block

    Modified from stackoverflow: https://stackoverflow.com/a/3906390

    For example:
        code = '''
        i = [0, 1, 2]
        for j in i:
            print(j)
        '''
        with capture_stdout() as s:
            exec(code)

        print("output: %s" % s.getvalue())
    """
    orig = sys.stdout
    stdout = sys.stdout = StringIO()
    yield stdout
    sys.stdout = orig


def get_all_descendants(kls: Type) -> Set[Type]:
    """Get all non-protocol classes which inherit from kls"""
    out: Set[Type] = set()

    if not getattr(kls, "_is_protocol", False):
        out.add(kls)

    for child in kls.__subclasses__():
        out = out.union(get_all_descendants(child))
    return out


def get_app_home() -> str:
    """Gets the folder where apps live

    The location for this folder is found through the APP_HOME environment
    variable which the README and install instructions direct you to
    set to the right location.

    If the environment variable is not set, an exception is raised
    """
    app_home = os.getenv('APP_HOME')
    if app_home is None:
        raise ValueError("APP_HOME environment variable not set. Check the docs")

    return app_home


# Function to check if a library is installed
def is_library_installed(library_name) -> bool:
    try:
        importlib.import_module(library_name)
        return True
    except ImportError:
        return False
