# This allows us to reference a class within itself without
# quoting it.
# See https://stackoverflow.com/questions/61544854/from-future-import-annotations
from __future__ import annotations

import re
from enum import Enum
from argparse import ArgumentTypeError
import collections.abc as abc
import dataclasses as dc
from typing import (
    Tuple, cast, List, Union, Optional,
    TYPE_CHECKING, Any, NamedTuple, Iterator,
    Iterable, Set, ClassVar, Type
)

from typing_extensions import (
    Protocol, runtime_checkable, Literal
)

from util.utils import get_all_descendants

import util.types as ts

if TYPE_CHECKING:
    from util.dfsan import DFSanExpr
    import z3


def get_base_loc_simple(loc: str) -> str:
    return loc.split('|')[0]


def get_base_loc_wrapper(loc: str) -> str:
    """Returns the base location for the passed stacktrace

    For stacktraces which have wrappers
    we want the 2nd frame in the stacktrace instead of the
    instrumentation wrapper (e.g. valgrind's own malloc, dfsan's
    custom malloc wrapper or wrapper for read/recv, etc).
    """
    return loc.split('|')[1]


@runtime_checkable
class PointOfInterest(Protocol):
    """Base protocol for all program points that we will attempt to manipulate"""
    # The program point this represents. Either a file/line combo
    # (foo.c:213) or a raw address (3980983)
    ppt: str
    # Unique ID. Used in pathfinder
    guid: str
    # Name of the point of interest, as it shows up in the json files
    name: ClassVar[str]

    def get_base_loc(self) -> str:...

    def get_full_loc(self) -> str:
        """Returns an easier to read representation of the passed location

        Instead of the stack trace being all in one line it splits it up
        in multiple lines and indents it.

        Useful for debugging purposes
        """
        return "\n\t" + self.ppt.replace("|", "\n\t")


    def get_exprs(self) -> Iterator['DFSanExpr']:
        """Get all DFSanExprs used by this point of interest"""
        from util.dfsan import DFSanExpr

        def rec(elts: Iterable[object]) -> Iterator['DFSanExpr']:
            """Iterate (recursively) through a list looking for DFSanExprs"""
            for elt in elts:
                if isinstance(elt, DFSanExpr):
                    yield elt
                elif isinstance(elt, str):
                    continue
                elif isinstance(elt, abc.Mapping):
                    yield from rec(elt.values())
                elif isinstance(elt, abc.Iterable):
                    # it's possible for an iterable to return itself
                    # which then causes an overflow, so we don't recurse
                    # in that case
                    if next(iter(elt), None) == elt:
                        continue

                    yield from rec(elt)

        return rec(self.__dict__.values())


    def get_bv_variables(self) -> Set[z3.BitVecRef]:
        """Get all z3 variables referenced by this sink"""
        out: Set[z3.BitVecRef] = set()
        for expr in self.get_exprs():
            out.update(expr.get_bv_variables())
        return out


    def get_indexof_names(self) -> Set[str]:
        """Get all indexofs referenced by this sink"""
        out: Set[str] = set()
        for expr in self.get_exprs():
            out.update(expr.indexof_names)
        return out


    def update(self: ts.T,
               **changes: Any) -> ts.T:
        """Given a dictionary of changed fields, copy this sink and
        perform said changes"""
        return dc.replace(self, **changes)


class HasStacktrace:
    """A point of interest which has a full stacktrace for its ppt"""
    ppt: str

    def get_base_loc(self) -> str:
        return get_base_loc_wrapper(self.ppt)


class HasSingleFrame:
    """A point of interest which only has one frame of stacktrace for its ppt"""
    ppt: str

    def get_base_loc(self) -> str:
        return get_base_loc_simple(self.ppt)


class BufferInfo(NamedTuple):
    """Separate class for buffer information

    This allows us to easily tell what fields of a sink
    specifically relate to the buffer (which most sinks share)
    and which do not
    """
    # expression for the size of the buffer
    size_expr: 'DFSanExpr[z3.BitVecRef]'
    # address of the start of the buffer
    address: int
    # concrete size of the buffer
    size: int


# This is a tad awkward. Real python wants sink's metaclass
# to inherit from Protocol's metaclass. Mypy doesn't support that,
# however, hence:
# See https://realpython.com/python-metaclasses/#type-and-class and
# https://stackoverflow.com/questions/57911603/overriding-the-str-method-for-classmethods-in-python
if TYPE_CHECKING:
    # this is not a typo. If you want to define a base metaclass,
    # the syntax is class Foo(type). But since we inherit from
    # protocol, we have to do Foo(type(Protocol)) in the 'real'
    # python
    ProtoMeta = type
else:
    ProtoMeta = type(Protocol)

class SinkMeta(ProtoMeta):
    """Metaclass for sinks

    This is the only way to override the string representation
    of a class
    """
    def cmd_line_name(cls) -> str:...

    def __str__(cls):
        return cls.cmd_line_name()


@runtime_checkable
class Sink(PointOfInterest, Protocol, metaclass=SinkMeta):
    """Base class for all sinks"""

    _all_sink_types: ClassVar[Optional[Set[Type[Sink]]]] = None

    @classmethod
    def get_all_sink_types(cls) -> Set[Type[Sink]]:
        """Get all non-protocol classes which inherit from Sink"""
        # Cache this -- we use it a lot and it doesn't change
        if cls._all_sink_types is None:
            cls._all_sink_types = get_all_descendants(cls)

        return cls._all_sink_types


    @classmethod
    def cmd_line_name(cls) -> str:
        """The name of the sink, as passed in on the command line

        Throws if called from a protocol sink class

        Name of the class, minus the 'Sink' suffix
        """

        if cls not in cls.get_all_sink_types():
            raise ValueError("Can't get command line name for abstract/non-leaf sink type")

        # Paranoia in case someone later tries messing with the naming scheme
        assert (re.match(r"^[A-Za-z_]+Sink$", cls.__name__))

        return cls.__name__.replace("Sink", "")


    @classmethod
    def cmd_line_choices(cls) -> List[str]:
        """All possible command line sink options"""
        return [sink_type.cmd_line_name() for sink_type in cls.get_all_sink_types()]


    @classmethod
    def from_cmd_line(cls, name: str) -> Type[Sink]:
        """Parse a Sink type from the command line"""
        for sink_type in cls.get_all_sink_types():
            # We want to ignore case when matching
            if sink_type.cmd_line_name().lower() == name.lower():
                return sink_type

        msg = "Invalid Sink type '%s'. Use one of %s" % (name, cls.cmd_line_choices())
        raise ArgumentTypeError(msg)


    @classmethod
    def from_sink_name(cls, name: str) -> Type[Sink]:
        for sink_type in cls.get_all_sink_types():
            if sink_type.name == name:
                return sink_type

        raise ValueError("Unknown sink type %s" % name)


@runtime_checkable
class BufferSink(Sink, Protocol):
    """Protocol for sinks that involve writing to/reading from a buffer"""

    # the size expression, address, and concrete size of the
    # target buffer
    buffer_info: BufferInfo


class IntegerOverflowSink(Sink, Protocol):
    """A sink that overflows a malloc integer argument"""
    def get_overflower(self, info: ts.BuildableInfoTy) -> ts.MallocOverflower: ...


class BufferOverflowSink(BufferSink, Protocol):
    """A sink that overflows a buffer"""
    def get_overflower(self) -> ts.BufferOverflower:...


class BulkOverflowSink(BufferSink, Protocol):
    """A sink that overflows a buffer with a chunk of memory"""
    def get_overflower(self) -> ts.BulkBufferOverflower:...


@runtime_checkable
class BlockAccessSink(BulkOverflowSink, Protocol):
    """A sink which overflows a continous chunk of memory
    with a specific size/index

    String sinks have a different api"""
    # z3 expression for the start address of the access
    index_expr: 'DFSanExpr[z3.BitVecRef]'
    # z3 expression for the size of the access
    size_expr: 'DFSanExpr[z3.BitVecRef]'
    # actual value of the size of the access
    transfer_size: int


@dc.dataclass()
class MallocSink(HasStacktrace, IntegerOverflowSink):
    """Represents a tainted value flowing into a malloc

    - ppt and guid are inherited.
    - alloc_expr is the z3 expression of the size-to-be-malloc-d
    """
    ppt: str
    alloc_expr: 'DFSanExpr[z3.BitVecRef]'
    guid: str
    name: ClassVar[str] = 'malloc'

    def get_overflower(self, info: ts.BuildableInfoTy) -> ts.MallocOverflower:
        from breaker.diode_z3formula import DFSanMallocArgOverflower
        return DFSanMallocArgOverflower(info)


@dc.dataclass()
class IndexSink(HasSingleFrame, BufferOverflowSink):
    """Represents a tainted read or write of a single value from a buffer

    - ppt, guid, and buffer_info are interited
    - index_expr is the z3 expression for the address the sink is accessing
    - in_loop tells us if the index is part of a loop
      - LoopIndexSinks are for loops that can be summarized. An IndexSink
        will be marked as in_loop if it is part of a loop that can't be
        summarized
    """
    ppt: str
    buffer_info: BufferInfo
    index_expr: 'DFSanExpr[z3.BitVecRef]'
    in_loop: bool
    guid: str

    name: ClassVar[str] = 'alloc_access'

    def get_overflower(self) -> ts.BufferOverflower:
        from breaker.diode_z3formula import DFSanIndexExprOverflower
        return DFSanIndexExprOverflower(self)


@dc.dataclass()
class MemtransferSink(HasSingleFrame, BlockAccessSink):
    """Represents a tainted memcpy

    - All fields are inherited
    """
    ppt: str
    buffer_info: BufferInfo
    index_expr: 'DFSanExpr[z3.BitVecRef]'
    size_expr: 'DFSanExpr[z3.BitVecRef]'
    transfer_size: int
    guid: str

    name: ClassVar[str] = 'memtransfer'

    def get_overflower(self) -> ts.BulkBufferOverflower:
        from breaker.diode_z3formula import DFSanMemtransferOverflower
        return DFSanMemtransferOverflower(self)


@dc.dataclass()
class DataSink(HasSingleFrame, Sink):
    """Represents the data within a tainted BlockAccessSink

    - ppt and guid are inherited
    - data is a list. Each entry has an expression for one byte of the DataSink,
      along with the offset of that byte relative to the start
    - address is the concrete addrss of the start of the destination of the
      transfer this data sink goes with
    - size is the concrete value for the size of this DataSink
    """
    ppt: str
    data: List[ts.DataSinkByte]
    address: int
    size: int
    guid: str

    name: ClassVar[str] = 'data'


@dc.dataclass()
class LoopAccessSink(HasSingleFrame, BufferOverflowSink):
    """Represents a summarizable loop access

    Specifically, this is a loop that we were able to figure out the
    scalar evolution of the access expr for

    - ppt, guid, and buffer_info are inherited
    - access_expr is the expression for the buffer access in terms
      of number of loop iterations
    - XXX: This probably needs expressions for max number of iterations,
      which exists in dfsan but isn't making it here
    """
    ppt: str
    buffer_info: BufferInfo
    access_expr: 'DFSanExpr[z3.BitVecRef]'
    guid: str
    observed_iters: Optional[int] = None
    step_true_byte: Optional[int] = None

    name: ClassVar[str] = 'loop_access'

    def get_overflower(self) -> ts.BufferOverflower:
        from breaker.diode_z3formula import DFSanLoopAccessOverflower
        return DFSanLoopAccessOverflower(self)


@dc.dataclass()
class InputSink(HasStacktrace, BlockAccessSink):
    """Represents a tainted input that can potentially overflow its destination.

    This is effectively a memcpy except from the outside world instead of
    elsewhere in the program, for example, a call to recv() where the
    size argument is tainted

    All fields are inherited from BlockAccessSink
    """
    ppt: str
    buffer_info: BufferInfo
    index_expr: 'DFSanExpr[z3.BitVecRef]'
    size_expr: 'DFSanExpr[z3.BitVecRef]'
    transfer_size: int
    guid: str

    name: ClassVar[str] = 'input'

    def get_overflower(self) -> ts.BulkBufferOverflower:
        from breaker.diode_z3formula import DFSanMemtransferOverflower
        return DFSanMemtransferOverflower(self)

@dc.dataclass()
class OverReadSink(HasSingleFrame, BlockAccessSink):
    """Represents a tainted memcpy where the src, not destination
    can be overflowed. Used in information leaks

    All fields are inherited from BlockAccessSink
    """
    ppt: str
    buffer_info: BufferInfo
    index_expr: 'DFSanExpr[z3.BitVecRef]'
    size_expr: 'DFSanExpr[z3.BitVecRef]'
    transfer_size: int
    guid: str

    name: ClassVar[str] = 'over_read'

    def get_overflower(self) -> ts.BulkBufferOverflower:
        from breaker.diode_z3formula import DFSanMemtransferOverflower
        return DFSanMemtransferOverflower(self)


@dc.dataclass()
class StringSink(HasStacktrace, BulkOverflowSink):
    """Represents a strcpy or cousin (strncpy, strlcpy, spritnf etc)

    - ppt, guid, and buffer_info are inherited
    - start_offset_expr is the expression for the offset of the copied
      portion of the string relative to the base string
    - len_expr is None in a strcpy, and the expression for `n` in a
      strncpy
    - len_val is None in a strcpy and the concrete value of `n` in a
      strncpy
    - str_addr is the runtime address of the string
    - string_name is our arbitrarily assigned name for the string being
      copied. Used to look up string metadata
    """
    ppt: str
    buffer_info: BufferInfo
    start_offset_expr: 'DFSanExpr[z3.BitVecRef]'
    len_expr: Optional['DFSanExpr[z3.BitVecRef]']
    len_val: Optional[int]
    str_addr: int
    string_name: str
    guid: str

    name: ClassVar[str] = 'string'

    def get_first_byte(self) -> int:
        from util.metadata import Metadata
        string_md = Metadata.get_first_string_info_for(self.string_name)
        return string_md.input_offset


    def get_overflower(self) -> ts.BulkBufferOverflower:
        from breaker.diode_z3formula import DFSanStringSinkOverflower
        return DFSanStringSinkOverflower(self)


@dc.dataclass()
class CommandExecSink(HasSingleFrame, BufferSink):
    """Represents a tainted sink flowing into a system/exec/etc

    - ppt, guid, and buffer_info are inherited
    - command_expr is the expression for the pointer passed into the
      system/exec/etc
    - string_name is our arbitrarily assigned name for the string being
      copied. Used to look up string metadata
    - command_addr is the concrete value of the pointer passed into the system/exec/etc
    - command_len is the length of the command (the string it's a part of could
      be bigger)
    - command is the actual tainted text which flowed into the system/exec/etc
    - """
    ppt: str
    buffer_info: BufferInfo
    command_expr: 'DFSanExpr[z3.BitVecRef]'
    string_name: str
    command_addr: int
    command_len: int
    command: bytes
    guid: str

    name: ClassVar[str] = 'command_exec'


@runtime_checkable
class Constraint(PointOfInterest, Protocol):
    """Base class for all constraint types"""


    @property
    def unique_expr_id(self) -> Tuple:
        """Components of this constraint that define its expression.

        If any of these differ, the expression represented by the
        constraint differs

        Note that these should never be the same across subclasses, so the
        first argument should always be the exact type of the object
        """
        pass


    def runtime_boolean_value(self) -> bool:
        """If this constraint is used as a boolean (usually in a branch),
        what will it be interpreted as?
        """
        pass


    def is_flipped(self, other: Constraint) -> bool:
        """Is this the other constraint but flipped?"""
        if not type(self) == type(other):
            return False

        if self.unique_expr_id != other.unique_expr_id:
            return False

        return self.runtime_boolean_value() != other.runtime_boolean_value()


@dc.dataclass()
class BranchConstraint(HasSingleFrame, Constraint):
    """Represents a tainted boolean branch

    - ppt and guid are inherited
    - expr is the expression that the branch is decided on
    - taken is the concrete value of expr
    """
    ppt: str
    expr: 'DFSanExpr[z3.BoolRef]'
    taken: bool
    guid: str
    # Loop annotation from dfsan_parse (None when the branch is not in a loop
    # or the trace predates the annotation).  exit_dir is the condition value
    # that leaves the loop.
    loop: Optional[str] = None
    exit_dir: Optional[bool] = None
    # Constant-continuation hint from dfsan_parse: when this branch compares
    # a tainted byte against a byte of a constant string walked by a pointer,
    # the conjunction pinning the following input bytes to the rest of that
    # string.  None when absent.
    continuation: Optional['DFSanExpr[z3.BoolRef]'] = None

    name: ClassVar[str] = 'branch'

    def exits_loop(self) -> bool:
        """Did the taken direction leave the enclosing loop?"""
        return self.exit_dir is not None and self.taken == self.exit_dir


    @property
    def unique_expr_id(self) -> Tuple:
        # XXX: should just return expr but this
        # might have perf issues so leaving it
        return (self.__class__, hash(self.expr))


    def runtime_boolean_value(self) -> bool:
        return self.taken

@dc.dataclass()
class SwitchConstraint(HasSingleFrame, Constraint):
    """Represents a tainted switch statement

    - ppt and guid are inherited
    - expr is the expression that the switch condition is decided on
    - value is the concrete value of expr
    - cases are all the possible values the switch expression could be
    """
    ppt: str
    expr: 'DFSanExpr[z3.BitVecRef]'
    value: int
    cases: [int]
    guid: str
    loop: Optional[str] = None
    exit_cases: Optional[List[int]] = None
    default_exits: Optional[bool] = None

    name: ClassVar[str] = 'switch'

    def exits_loop(self) -> bool:
        if self.loop is None or self.exit_cases is None:
            return False
        if self.value in self.cases:
            return self.value in self.exit_cases
        return bool(self.default_exits)

    @property
    def unique_expr_id(self) -> Tuple:
        # XXX: should just return expr but this
        # might have perf issues so leaving it
        return (self.__class__, hash(self.expr))

    # NOTE: Definitely not named correctly but still, it's okay cause we need
    # something working
    def runtime_boolean_value(self) -> bool:
        return self.value

@dc.dataclass()
class GetenvConstraint(HasStacktrace, Constraint):
    """Represents a getenv, which may or may not have gotten anything.

    We treat this as a constraint on "did the getenv get anything" --
    a very common pattern is "get variable", "check if got variable is null".
    Thus, we use the null-ness of the result as its truth value -- if there's
    a branch on it, it will be looking at the null-ness.

    Note that this means that two getenvs which get the same variable, both
    of which have values, but the values are different, will register as the same.
    This is intentional -- if those values are later strcmp-d, then the strcmps
    will register as different

    - ppt and guid are inherited
    - var_name is the name of the environment variable that this getenv tried to get
    - result is the returned value
    """

    ppt: str
    var_name: bytes
    result: bytes
    guid: str

    name: ClassVar[str] = 'getenv'


    @property
    def unique_expr_id(self) -> Tuple:
        return (self.__class__, self.var_name)


    def runtime_boolean_value(self) -> bool:
        return bool(self.result)


@dc.dataclass()
class StrcmpConstraint(HasStacktrace, Constraint):
    """Represents a strcmp being used as a constraint point.

    The only actual use of strcmp-as-branch I have seen is "if(strcmp(...))".
    Thus, we only care if the strings are equal-or-not. It's possible somewhere
    someone actually checks for strcmp's int value, but we'll deal with that
    when relevant, since it will make the code much more complex.

    - ppt and guid are inherited
    - cmp_text is the actual text the tainted string was compared to
    - tainted_txt is the actual text of the tainted string
    - tainted_str_name is the z3-name of the tainted string
    - tainted_str_expr is z3 expression representing the offset from the start of
      tainted_str_name to the actual address passed into the strcmp
    - fn_name is the name of the string compare function. Useful because we support
      vanilla strcmp but also strcasecmp etc variations
    """

    ppt: str
    cmp_txt: bytes
    tainted_txt: bytes
    tainted_str_name: str
    tainted_str_expr: 'DFSanExpr[z3.BitVecRef]'
    fn_name: str
    guid: str

    name: ClassVar[str] = 'strcmp'


    @property
    def unique_expr_id(self) -> Tuple:
        return (self.__class__,
                self.tainted_str_name,
                self.tainted_str_expr,
                self.fn_name,
                self.cmp_txt)


    def runtime_boolean_value(self) -> bool:
        if self.fn_name == 'strcmp':
            return self.cmp_txt == self.tainted_txt
        if self.fn_name == 'strcasecmp':
            return self.cmp_txt.lower() == self.tainted_txt.lower()
        if self.fn_name == 'strstr':
            return self.cmp_txt in self.tainted_txt
        raise NotImplementedError("Handle strcmp of type %s" % self.fn_name)
