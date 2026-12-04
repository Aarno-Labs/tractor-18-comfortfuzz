from collections import (
    defaultdict,
    OrderedDict
)
import os
import re

import ac2_logging

from typing import (
    Pattern, List, Optional, Tuple, Callable, Union,
    cast, Sequence, Iterable, Dict, Set, Type
)
import util.types as ts
import util.generics as gs
from util.dfsan import get_ordered_constraints
from util.metadata import Metadata

from util.sinks import (
    Constraint,
    PointOfInterest
)

class SinkNotFoundException(Exception):
    """Custom exception raised when we can't find the sink you asked for"""
    pass

# Pre-compile the regex to speed up the parsing of program points
PP_PATTERN = re.compile(r'(?P<exe>.*);'
                        r'(?P<path>.*)@'
                        r'(?P<line>\d+):'
                        r'(?P<func>.*)\+'
                        r'(?P<offset>\d+)')


class ParsedPP(object):
    """Represents a program point"""

    def __init__(self, pp, pp_pattern=PP_PATTERN):
        #type: (str, Pattern) -> None
        """Parses the passed program point

        The program point is assumed to be of the form:
        <program_name>;<path to file>@<line_number>:<offset>
        e.g.
        pngCleanOverflow;~/pngCleanOverflow/pngCleanOverflow.c@72:main+488

        We use named groups to make the retrieval process easier to grok.

        If the regex fails to produce a match or something else goes wrong,
        an exception is raised
        """
        parsed = pp_pattern.match(pp)
        if not parsed:
            raise ValueError("Invalid program point/location "
                             "passed: %s" % pp)

        self.exe = parsed.group('exe')
        self.path = parsed.group('path')
        self.line = int(parsed.group('line'))
        self.func = parsed.group('func')
        # since offsets can change (e.g. across recompiles) we store
        # them but don't use for eq or hash
        self.offset = int(parsed.group('offset'))


    def __str__(self):
        """Returns a string representation of this object

        You can reconstruct a ParsedPP object from its string representation:
        self == ParsedPP(self.__str__())
        """
        return "%s;%s@%d:%s+%d" % (self.exe,
                                   self.path, self.line,
                                   self.func, self.offset)


    def __repr__(self):
        """For %r"""
        return "%s;%s@%d:%s+%d" % (self.exe,
                                   self.path, self.line,
                                   self.func, self.offset)


    def __eq__(self, other):
        return (self.exe == other.exe) and \
               (self.path == other.path) and \
               (self.line == other.line) and \
               (self.func == other.func)

    def __ne__(self, other):
        return (self.exe != other.exe) or \
               (self.path != other.path) or \
               (self.line != other.line) or \
               (self.func != other.func)


    def __hash__(self):
        return hash((self.exe, self.path, self.line, self.func))


    def loc(self):
        #type: () -> str
        """Returns a string containing our location
        """
        return "%s:%s" % (self.path, self.line)


    def base_loc(self):
        #type: () -> str
        """Returns a string containing our base location

        The base location doesn't include the full path to the source file.
        """
        return "%s@%s" % (os.path.basename(self.path), self.line)


# XXX: Do a generic here
MatchFn = Callable[[PointOfInterest], bool]

def _find_last_matching_poi(points_of_interest: Sequence[PointOfInterest],
                              match_func : MatchFn
                             ) -> Sequence[PointOfInterest]:
    """Given a list of points of interest, finds all of them up to (and including)
    the last matching one

    - match_func is a function that receives a point of interest and returns
      True if it matches
    """
    logger = ac2_logging.logger("sinks")

    found_it = False
    idx = len(points_of_interest) - 1

    for x in reversed(points_of_interest):
        if match_func(x):
            found_it = True
            break
        idx -= 1

    if not found_it:
        raise SinkNotFoundException()

    pruned_list = points_of_interest[:idx+1]

    logger.debug("Found last matching point of interest at index %d. Have %d sinks and "
                 "constraints left", idx, len(pruned_list))

    return pruned_list


def extract_sinks(calcs_file: str,
                  sink_types: Iterable[Type[gs.Sink]],
                  target: Optional[str] = None,
                  return_all_constraints: bool=True
                 ) -> Tuple[List[gs.Sink], List[Constraint]]:
    """Reads sinks and constraints from the passed calcs file

    Only sinks of type 'sink_types' (an interable of Sink classes) will
    be returned.

    target is an optional string. If passed, only those sinks whose
    program point contains this string will be returned.

    if return_all_constraints is False, constraints which happened after
    the last sink found are not returned.

    The return value is a 2-element tuple:
    - List of sinks found matching the passed sink types and target (if
      passed)
    - List of constraints found in the calcs file.

    If you passed a target and it cannot be found an exception is raised.
    """
    logger = ac2_logging.logger("sinks")
    logger.debug("[calcs_file: %s]", calcs_file)
    logger.debug("Only interested in these sink types: %s", sink_types)

    sink_types_str = [t.name for t in sink_types]

    if target:
        match_func = lambda sink: sink.name in sink_types_str and target in sink.ppt
        # without this cast we get this type error:
        #   Unsupported operand types for in ("Optional[str]" and "Ppt")
        # The reason for that seems to be that mypy doesn't consider the
        #   if target:
        # check to be valid later on when the lambda function is called
        match_func = cast(MatchFn, match_func)
    else:
        match_func = lambda sink: sink.name in sink_types_str

    # load sinks and constraints from the initial analysis file.
    orig_list = get_ordered_constraints(calcs_file)

    logger.debug("Got %d sinks and constraints from calcs file",
                 len(orig_list))

    # Find the last matching sink. We don't want to return constraints past it
    pruned_list = _find_last_matching_poi(orig_list, match_func)

    # Split up sinks and constraints
    sinks: List[gs.Sink] = []
    all_constraints: List[Constraint] = []
    current_sink_constraints: List[Constraint] = []
    for x in pruned_list:
        if isinstance(x, Constraint):
            current_sink_constraints.append(x)
        elif match_func(x):
            x = cast(gs.Sink, x)
            sinks.append(x)
            all_constraints.extend(current_sink_constraints)
            current_sink_constraints = []

    if return_all_constraints:
        all_constraints.extend(current_sink_constraints)

    # Finally do some constraint filtering:
    # - multiple constraints with same location and program point are collapsed into one
    # - constraints which have the same expression and location # and show up as both true
    # and false are filtered out
    consistent_constraints = remove_inconsistent_constraints(all_constraints)
    logger.debug("Removed %d inconsistent constraints from %d original ones",
                 len(pruned_list) - len(consistent_constraints),
                 len(pruned_list))

    logger.debug("Got %d sinks and %d constraints", len(sinks), len(consistent_constraints))

    return (sinks, consistent_constraints)


def remove_inconsistent_constraints(orig_constraint_list: Sequence[Constraint]) -> List[Constraint]:
    """
    Filter out any constraints that have both T and F directions recorded

    Loops that iterate over increasing constants will be considered
    distinct, because we define same-ness of constraint as
    ppt + unique expresion
    """
    directions: Dict[Tuple, Set[bool]] = defaultdict(set)
    constraints: Dict[Tuple, Constraint] = OrderedDict()
    for oc in orig_constraint_list:
        k: Tuple = (oc.ppt, oc.unique_expr_id)
        directions[k].add(oc.runtime_boolean_value())

        if k not in constraints:
            constraints[k] = oc

    l: List[Constraint] = []
    for (k, oc) in constraints.items():
        if len(directions[k]) == 1:
            l.append(oc)

    return l

