"""String generator

Once we have the assignments from the String Overflower, we create an empty
StringGen object (defined below), which is a list of Characters (also defined below).
Each Character keeps track of all the possible ascii characters it is allowed to
have (using a list of possible ranges). We expand the string whenever we access
off its end

For each index expression, we have a needle and a location for it. We assign the
characters at its location to its needle.

As a hack to make sure we don't get indexes where they shouldn't be, we disallow
any character which shows up in an index from being a possibility for any
character which does not

We then output the string which is just a value chosen arbitrarily
from each character

As an example:

Given:

A_needle = "e"
A = 2
B = "uuid"
B = 4

Assume a-z are the only valid characters.
We start with an empty string:           S = []

A + len("e") - 1 = 3, so                 S = [[a-z][a-z][a-z]]
Apply the index:                         S = [[a-z][a-z][e]]

B + len("uuid") - 1 = 7, so              S = [[a-z][a-z][e][a-z][a-z][a-z][a-z][a-z]]
Apply the index:                         S = [[a-z][a-z][e][a-z][u][u][i][d]]

Now apply the hack. none of [euuid] are allowd to be possibilities
for unassigned characters:
                                         S = [[a-c|f-h|j-t|v-z][a-c|f-h|j-t|v-z][e][a-c|f-h|j-t|v-z][u][u][i][d]]

Now output the string: "aaeauuid"
"""

from typing import (
    List, Iterable, Optional, NamedTuple, Dict, Tuple, Set
)

import ac2_logging

from util.utils import (
    Range,
    first_match
)

import util.types as ts
from util.metadata import Metadata


IndexOfAssignment = NamedTuple('IndexOfAssignment',
                               [
                                # the offset of the indexof's assignment
                                # relative to the start of the string
                                ('off_val', int),

                                # the offset of the of the pointer the index
                                # operation started from, relative to the
                                # start of the string
                                ('off_start_val', int),

                                # the needle the index of is looking for
                                ('needle', bytes)
                               ])


StringAssignment = NamedTuple('StringAssignment',
                              [
                               # new size of the string
                               ('new_size', int),

                               # old size of the string
                               ('old_size', int),

                               # the byte offset into the input file
                               ('start_offset', int)
                              ])


# Names of the z3 variable which represents how far into the string
# the copy starts/ends
STRING_COPY_START_NAME = "string_copy_start_offset"
STRING_COPY_END_NAME = "string_copy_end_offset"


class Character(object):
    """Immutable Class which represents all the possibilities a given
    character can take

    Represented by a tuple of Ranges (see util.utils). By default, it's
    a single range containing all possibilities, but as possibilites are
    removed, its single range will split

    A tuple is used to represent its range because tuples are immutable, and
    only immutable entries can be dictionary keys"""

    # This registry (combined with the _get method)
    # means that each (immutable) character range only
    # appears once. This allows us to support much larger
    # strings than would otherwise be possible
    ranges_to_chars = {} #type: Dict[Tuple[Range, ...], Character]

    # __init__ checks for this object as its second parameter,
    # which means it's much harder to accidentally call it from
    # somewhere it's not supposed to. Because python doesn't have
    # encapsulation >.<
    init_key = object()

    def __init__(self, range_list, init_key):
        #type: (Tuple[Range, ...], object) -> None
        """THIS SHOULD ONLY EVER BE CALLED IN _get"""

        assert init_key == self.init_key, \
               "__init__ should only be called from Character._get"

        # range_list has to be a Tuple because it has to be
        # hashable/immutable and preserve order, and Tuples fit that bill
        self.range_list = range_list


    def __str__(self):
        #type: () -> str
        return "{%s}" % ",".join("%s" % r for r in self.range_list)


    @classmethod
    def _get(cls, range_list):
        #type: (Tuple[Range, ...]) -> Character
        """Call this to get a new Character. External callers
        should probably be using get_interval or get_constant"""
        if range_list in cls.ranges_to_chars:
            return cls.ranges_to_chars[range_list]

        char = cls(range_list, cls.init_key)
        cls.ranges_to_chars[range_list] = char
        return char


    @classmethod
    def get_interval(cls, start, stop):
        #type: (int, int) -> Character
        """Get a character with possibilties from start through stop"""
        return cls._get((Range(start, stop),))


    @classmethod
    def get_constant(cls, n):
        #type: (int) -> Character
        """Get a character which only contains n"""
        return cls._get((Range(n, n),))


    @property
    def min_code(self):
        #type: () -> int
        """Get lowest possible character code"""
        return self.range_list[0].start


    @property
    def max_code(self):
        #type: () -> int
        """Get highest possible character code"""
        return self.range_list[-1].stop

    def concretize(self, idx: int) -> int:
        """Get a concrete value for this character

        idx is used to choose the default value since just putting AAAA
        everywhere gets confusing
        """
        # Our default will be ABCD...
        default_char_code = ord('A') + (idx % 26)
        if self.contains(default_char_code):
            return default_char_code
        return self.min_code

    def is_constant(self):
        #type: () -> bool
        return self.min_code == self.max_code


    def contains(self, n):
        #type: (int) -> bool
        """True if n is a possibility for this character"""
        return first_match(self.range_list, lambda r: r.contains(n)) is not None


    def without_vals(self, vals):
        #type: (Iterable[int]) -> Character
        """Disallow the passed values for this character

        Returns a new character which is the same as this character without
        any of the passed vals as a possibility.
        """
        new_range_list = self.range_list
        for n in vals:
            idx = first_match(new_range_list, lambda r: r.contains(n))
            if idx is None:
                continue

            r = new_range_list[idx]

            if n == r.stop:
                new_ranges = (Range(r.start, n - 1),) #type: Tuple[Range, ...]
            elif n == r.start:
                new_ranges = (Range(n + 1, r.stop),)
            else:
                new_ranges = r.without_val(n)

            new_range_list = new_range_list[:idx] + new_ranges + new_range_list[idx + 1:]

        if not new_range_list:
            raise Exception("Removed all possibilites for character")

        return self._get(new_range_list)


class StringGen(object):
    """Class which generates a string according to some constraints

    Usage is to set each constraint on the string (currently just set_indexof),
    and then call generate_bytes to get a concrete string which fulfills the
    constraints
    """
    # Default sets of allowed characters (inclusive)
    DEFAULT_MIN_CHAR = 1
    DEFAULT_MAX_CHAR = 255


    def __init__(self, size, bad_bytes):
        #type: (int, Optional[List[int]]) -> None
        self.bad_bytes = set(bad_bytes) if bad_bytes else set()
        self.chars = self._gen_chars(size)


    def __str__(self):
        #type: () -> str
        return "<%s>" % " ".join("%s" % c for c in self.chars)


    def _gen_chars(self, size):
        #type: (int) -> List[Character]
        """Generate a list of <size> unconstrained characters"""
        return [Character.get_interval(self.DEFAULT_MIN_CHAR, self.DEFAULT_MAX_CHAR)] * size


    def set_indexof(self, index_info):
        #type: (IndexOfAssignment) -> None
        """Set the constraint defined by indexof_info"""
        logger = ac2_logging.logger("file_mutators")
        logger.debug("Setting indexof for %s", index_info)

        # Paranoia: If the needle consists of only one character (even
        # if it's repeated) make sure that character is in the bad_bytes, otherwise
        # we run the risk of filling the string with that character and breaking
        # everything.
        #
        # The reason we only worry about needles that have one single character
        # is because the way we fill in strings is we choose one character as
        # filler, so there's an extremely small chance of randomly generating
        # things that would match multi-character needles.
        needle_chars = set(index_info.needle)
        needle_length = len(index_info.needle)
        # DFSan encodes null-byte searches (strlen/strnlen) with an empty needle
        # (b'') rather than b'\x00'.  Both forms should be treated as null-needle.
        is_null_needle = needle_length == 0 or index_info.needle == b'\x00'
        if not is_null_needle and len(needle_chars) == 1:
            the_char = needle_chars.pop()
            if the_char not in self.bad_bytes:
                raise ValueError("Found needle with only one character: '%s'. That "
                                 "character should be in the AppInfo's bad bytes: '%s'" %
                                 (the_char, self.bad_bytes))

        base_offset = index_info.off_val
        logger.debug("Base offset is %s", base_offset)

        # For null-byte needle (e.g. strlen() and strnlen()): place the null
        # terminator at base_offset and zero out the rest of the string.  We
        # handle this before the generic resize-and-fill loop because the null
        # byte is the *terminator*, not a filler character to avoid.
        if is_null_needle:
            logger.debug("Null-byte needle: placing null terminator at offset %d", base_offset)
            if base_offset >= len(self.chars):
                self.chars = self.chars + self._gen_chars(base_offset + 1 - len(self.chars))
            self.chars[base_offset] = Character.get_constant(0)
            for i in range(base_offset + 1, len(self.chars)):
                self.chars[i] = Character.get_constant(0)
            return

        if (base_offset + needle_length) > len(self.chars):
            delta = base_offset + needle_length - len(self.chars)
            logger.debug("Adding extra length to string. Base_offset = %d, value = %d, "
                         "len(chars) = %d", base_offset, needle_length, len(self.chars))
            self.chars = self.chars + self._gen_chars(delta)

        for (str_offset, code) in enumerate(index_info.needle):
            idx = base_offset + str_offset
            char = self.chars[idx]

            logger.debug("setting string index %d to %d", idx, code)
            logger.debug("char possibilities are %s", char)

            if not char.contains(code):
                raise Exception("Attempting to assign index for needle %r to offset %s."
                                "Found conflicting requirements" %
                                (index_info.needle, idx))

            self.chars[idx] = Character.get_constant(code)


    def generate_bytes(self):
        #type: () -> List[int]
        """Call once all the string conditions are in place to generate the bytes"""
        # XXX: This is a hack
        # It should be replaced with finite automata at some point.
        # Given the list of bad_bytes that the 'operator' has filled in the AppInfo
        # object, make sure none of those are used for the characters for which we
        # have more than one choice on which character they can take.
        self.chars = [c if c.is_constant() else c.without_vals(self.bad_bytes)
                      for c in self.chars]

        return [char.concretize(idx) for idx, char in enumerate(self.chars)]


    @classmethod
    def get_from_assignments(cls,
                             assignments,       #type: ts.Assignment
                             bad_bytes,         #type: Optional[List[int]]
                            ):
        #type: (...) -> Optional[StringGen]
        """Generate a string for the passed assignment

        If it contains a string assignment, return a StringGen
        to fulfill said assignment. Otherwise return None.
        """
        string_name = get_string_assignment_name(assignments)
        if string_name is None:
            return None

        out = StringGen(assignments[string_name], bad_bytes)
        for name in assignments.keys():
            if not name.startswith("**index_"):
                continue
            indexof_assignment = get_indexof_assignment(name, assignments)
            out.set_indexof(indexof_assignment)

        return out


def get_string_assignment_name(assignments):
    #type: (ts.Assignment) -> Optional[str]
    """Given a z3 assignment/solution, get the name of the string assigned within

    Return None if none exist"""
    string_names = [name for name
                    in assignments.keys()
                    if name.startswith("dfsan_top_level_string")]
    if not string_names:
        return None

    if len(string_names) > 1:
        raise NotImplementedError("We don't handle more than one string assignment")

    return string_names[0]


def get_string_assignment(string_name, assignments):
    #type: (str, ts.Assignment) -> StringAssignment
    """Given a string name, extract the necessary assignment info from
    its assignment and the global metadata"""
    logger = ac2_logging.logger("string_mutator")
    if not string_name in assignments:
        raise ValueError("Failed to find string %s in assignments: %s" %
                         (string_name, assignments))

    # We want the string information for the original seed file, because
    # that's the file that's being mutated
    string_info = Metadata.get_first_string_info_for(string_name)
    out = StringAssignment(new_size=assignments[string_name],
                           old_size=string_info.length,
                           start_offset=string_info.input_offset)
    logger.debug("got string assignment for %s: %s", string_name, out)
    return out


def get_indexof_assignment(indexof_name, assignments):
    #type: (str, ts.Assignment) -> IndexOfAssignment
    """Given an indexof name, extract the necessary assignment info from
    its assignment and the global metadata"""
    logger = ac2_logging.logger("string_mutator")
    if not indexof_name in assignments:
        raise ValueError("Failed to find indexof %s in assignments: %s" %
                         (indexof_name, assignments))

    # We need the latest indexof info because we use the string
    # address there to normalize the current indexof assignment,
    # which is based off of the latest run
    indexof_info = Metadata.get_first_indexof_info_for(indexof_name)

    # if assignments[indexof_name] == 0:
    #     raise NotImplementedError("We don't support setting indexes to not found")

    out = IndexOfAssignment(off_val=assignments["**off_%s" % indexof_name],
                            off_start_val=assignments["**off_start_%s" % indexof_name],
                            needle=indexof_info.needle)
    logger.debug("got indexof assignment for %s: %s", indexof_name, out)
    return out
