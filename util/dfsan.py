#!/usr/bin/env python
"""Functions to interact with DFSan generated files
"""
from __future__ import annotations

# Unofficial tests suggests simplejson is faster and uses less memory
# than the standard json package, which can be important for things like
# parsing index expression calcs files which can be really big (hundreds
# of megs)
import json   # the standard module: the simplejson in this environment has no C extension and decoded every trace in Python (207 s of a 20 min hiredis run, 2026-11-20)
from base64 import b64decode
import re
import sys

from dataclasses import dataclass
from typing import (
    List, Set, Union, Any, cast,
    Optional, Iterable, IO,
    Sequence, Tuple, TypeVar,
    Callable, Generic, Type, Dict
)

import z3

import ac2_logging

from util.lazy_value import LazyValue

from util.utils import (
    encode,
    get_raw_byte_info
)
import util.types as ts
from util.gz_json import open_maybe_gzip
from util.z3_expr_utils import Z3ExprUtils
from util.metadata import Metadata
from util.string_gen import (
    STRING_COPY_START_NAME,
    STRING_COPY_END_NAME
)
from util.sinks import (
    MallocSink,
    IndexSink,
    MemtransferSink,
    DataSink,
    LoopAccessSink,
    InputSink,
    OverReadSink,
    StringSink,
    CommandExecSink,
    Constraint,
    BranchConstraint,
    StrcmpConstraint,
    SwitchConstraint,
    GetenvConstraint,
    BufferInfo,
    Sink,
    PointOfInterest
)


class StringInfo(object):
    def __init__(self,
                 address, #type: int
                 length, #type: int
                 chars, #type: List[ts.BytesDiskRepr]
                 parse_expr_fn #type: Callable[[str], z3.BitVecRef]
                ):
        #type: (...) -> None
        """Metadata for a string that has operations we care about performed on it

        Attributes are:

        - address: the address in memory of the string. Used to normalize indexofs
          against this string
        - length: the length of the string
        - chars: the list of chars that make up the string. They contain the offset
          into the string and the expression of the character in question
        """
        assert chars, "Got stringInfo without any tainted characters"
        self.address = address
        self.length = length
        # Parse each char expression lazily: _dict_parse calls z3.parse_smt2_string
        # on the whole preamble every call (~2 MB for real apps), and a single
        # StringInfo can have tens of thousands of chars. Eager parsing turned
        # init_from_calcs into O(chars * preamble_size) work (~minutes). Bind
        # `raw` via default-arg so each lambda captures its own value, not the
        # final loop variable (the historical gotcha the old comment warned about).
        self.chars = [{'offset': char['offset'],
                       'expr': DFSanExpr(lambda raw=char['expr']: parse_expr_fn(raw))}
                      for char in chars] #type: List[ts.CharExpr]

        self._input_offset = None #type: Optional[int]


    @property
    def input_offset(self):
        #type: () -> int
        """Get the byte of the original seed file that this string starts at

        iterate through the list of characters that make up the string. Get
        their expressions, and look for the bytes in those expressions, and
        get the first of those bytes
        """
        if self._input_offset is not None:
            return self._input_offset

        self._input_offset = sys.maxsize
        byte_names = set() #type: Set[str]
        for char in self.chars:
            expr = char['expr']
            byte_names = byte_names.union(var.decl().name() for var
                                          in expr.get_bv_variables())
        assert byte_names, "Got stringInfo without any input bytes"
        for name in byte_names:
            start = get_raw_byte_info(name)['start']
            if start < self._input_offset:
                self._input_offset = start
        return self._input_offset


    def contents(self, seed_file: str) -> bytes:
        """Gets the contents of the string from the passed seed file"""
        with open(seed_file, 'rb') as f:
            f.seek(self.input_offset)
            return f.read(self.length)


    def __repr__(self):
        #type: () -> str
        return "StringInfo(address=%s, length=%s, input_offset=%s)" % \
            (self.address, self.length, self.input_offset)


    def to_json(self):
        #type: () -> ts.StringInfoToJson
        return {"address": self.address,
                "length": self.length,
                "chars": self.chars}


    @classmethod
    def _from_json(cls, json_in, parse_expr_fn):
        #type: (ts.CalcsFileStringInfo, Callable[[str], z3.BitVecRef]) -> StringInfo
        return cls(address=json_in["address"],
                   length=json_in["length"],
                   chars=json_in["chars"],
                   parse_expr_fn=parse_expr_fn)


    @classmethod
    def from_calcs_file(cls, json_in):
        #type: (ts.CalcsFileStringInfo) -> StringInfo
        captured = _z3_dict_cache
        if captured is not None:
            def _dict_parse(expr_in: str) -> z3.BitVecRef:
                sort = _infer_dict_sort(captured, expr_in)
                if sort is None:
                    raise ValueError(
                        f"Cannot infer BV sort for StringInfo expr {expr_in!r}"
                    )
                return Z3ExprUtils.raw_z3_expression_bv(
                    _make_dict_bv_smt2(captured, expr_in, sort))
            return cls._from_json(json_in, _dict_parse)
        return cls._from_json(json_in, Z3ExprUtils.raw_z3_expression_bv)


    @classmethod
    def from_noncalcs_file(cls, json_in):
        #type: (ts.CalcsFileStringInfo) -> StringInfo
        """Create a StringInfo from the python-generated non-calcs-file representation"""

        def parse(start_str):
            #type: (str) -> z3.BitVecRef
            """Wrapper to make sure start is a bitvector"""
            expr = Z3ExprUtils.expr_from_json(start_str)
            assert z3.is_bv(expr), "Non-bitvector char expr? Expr is %s" % expr.sexpr()
            return cast(z3.BitVecRef, expr)

        return cls._from_json(json_in, parse)


class IndexOfInfo(object):
    # start_expr can be expensive to parse, so we only do so when necessary
    start_expr = LazyValue[z3.BitVecRef]("start_expr")
    # Its width is start_expr's, and reading that parses the trace's whole z3 dictionary:
    # lazy too, or every load of a trace pays one such parse per index-of entry.
    string_expr = LazyValue[z3.BitVecRef]("string_expr")

    def __init__(self,
                 string_name: str,
                 needle: bytes,
                 start_expr: Callable[[], z3.BitVecRef],
                 concrete_value: Optional[int] = None
                ):
        #type: (...) -> None
        """Represents an indexof. Attributes are:

        - string_name: name of the string the indexof is indexing into
        - needle: the *contents* of the string the indexof is looking for
        - start_expr: the (lazy) expression that defines where this
          index of starts -- it's the expression of `str` in `strstr(str, "hello")`
        - concrete_value: the actual value found with the current input --
          the return value of `strstr(str, "hello")`. If it's None, this
          is a synthetic IndexOfInfo that never really ran.
        - string_info: metadata for the string this index is operating
          on. This needs to be cached here or else different versions
          of the string info will cause horrible headaches
        """
        assert isinstance(needle, bytes)
        self.string_name = string_name
        self.needle = needle
        self.start_expr = start_expr
        self.concrete_value = concrete_value
        # This is a bit of a hack. We need a bitvector variable
        # which refers to the string so that get_relevant_variables
        # (and thus DFSanExpr.get_bv_variables) can return a reference
        # to the string
        self.string_expr = lambda: z3.BitVec(string_name, self.start_expr.size())
        self.string_address = Metadata.get_latest_string_info_for(self.string_name).address


    @property
    def concrete_offset(self) -> Optional[int]:
        """Distance from start of string to needle in current input

        If there's no concrete_value (this IndexOfInfo is synthetic
        and never actually ran) *or* if concrete_value == 0 (the
        IndexOf ran, but didn't find anything), this is None -- there's
        no offset if it didn't run, and also none if it wasn't found
        """
        if not self.concrete_value:
            return None
        return self.concrete_value - self.string_address


    def __repr__(self):
        #type: () -> str
        return "IndexOfInfo(string_name=%s, needle=%r, start_expr=%s, " \
            "concrete_value=%s, string_expr=%s, string_address=%d)" % \
            (self.string_name, self.needle, self.start_expr,
             self.concrete_value, self.string_expr, self.string_address)


    def get_relevant_variables(self):
        #type: () -> Set[z3.BitVecRef]
        """Returns the bitvector variables, which, if changed, can
        change this indexof

        This is:
        - Variables in the start expr
        - Variable representing the string
        """
        the_vars = set(Z3ExprUtils.get_bv_variables_for(self.start_expr))
        the_vars.add(self.string_expr)
        return the_vars


    def to_json(self) -> ts.CalcsFileIndexOfInfo:
        """Output to json"""
        return {"string_name": self.string_name,
                "needle": self.needle,
                "start_expr": Z3ExprUtils.expr_to_json(self.start_expr),
                "concrete_value": self.concrete_value,
                "__type__": self.__class__.__qualname__}


    @staticmethod
    def from_calcs_file(json_in: ts.CalcsFileIndexOfInfo) -> IndexOfInfo:
        """Create an IndexOfInfo from the C++-generated calcs file representation"""
        captured = _z3_dict_cache
        if captured is not None:
            raw_expr = json_in["start_expr"]
            sort = _infer_dict_sort(captured, raw_expr)
            if sort is None:
                raise ValueError(
                    f"Cannot infer BV sort for IndexOfInfo start_expr {raw_expr!r}"
                )
            smt2 = _make_dict_bv_smt2(captured, raw_expr, sort)
            return IndexOfInfo(string_name=json_in["string_name"],
                               needle=encode(json_in["needle"]),
                               start_expr=lambda: Z3ExprUtils.raw_z3_expression_bv(smt2),
                               concrete_value=json_in["concrete_value"])
        return IndexOfInfo(string_name=json_in["string_name"],
                           needle=encode(json_in["needle"]),
                           start_expr=lambda: Z3ExprUtils.raw_z3_expression_bv(json_in["start_expr"]),
                           concrete_value=json_in["concrete_value"])


    @staticmethod
    def from_noncalcs_file(json_in: ts.CalcsFileIndexOfInfo) -> IndexOfInfo:
        """Create an IndexOfInfo from the python-generated non-calcs-file representation"""

        def parse(start_str: str) -> z3.BitVecRef:
            """Wrapper to make sure start is a bitvector"""
            expr = Z3ExprUtils.expr_from_json(start_str)
            assert z3.is_bv(expr), "Non-bitvector Index start??"
            return cast(z3.BitVecRef, expr)

        klass = json_in['__type__']
        if klass == IndexOfInfo.__qualname__:
            return IndexOfInfo(string_name=json_in["string_name"],
                               needle=encode(json_in["needle"]),
                               start_expr=lambda: parse(json_in["start_expr"]),
                               concrete_value=json_in["concrete_value"])
        elif klass == SynthIndexOfInfo.__qualname__:
            return SynthIndexOfInfo(string_name=json_in["string_name"],
                                    needle=encode(json_in["needle"]),
                                    start_expr=lambda: parse(json_in["start_expr"]))
        else:
            raise ValueError(f"Unknown IndexOfInfo type: {klass}")


    @staticmethod
    def get_needle_length(name):
        #type: (str) -> int
        """Get the length of the needle that the indexof named name is looking for

        start/end offsets are hardcoded to 0
        """
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            return 0

        info = Metadata.get_first_indexof_info_for(name)
        return len(info.needle)


    @staticmethod
    def get_offset_var(name, sz):
        #type: (str, int) -> z3.BitVecRef
        """Get the variable representing the offset of the indexof from the string start"""
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            return z3.BitVec(name, sz)

        return z3.BitVec("**off_%s" % name, sz)

    @staticmethod
    def get_offset_var_name(name):
        #type: (str) -> str
        """Get the name of the variable representing the offset of the indexof
        from the string start"""
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            return name

        return "**off_%s" % name

    @staticmethod
    def get_offset_start_var(name, sz):
        #type: (str, int) -> z3.BitVecRef
        """Get the result of get_absolute_start_var, but normalized relative
        to the address of the string"""
        # XXX: more verbose
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            raise ValueError("Copy start/end do not have locations the indexof "
                             "is looking from")

        return z3.BitVec("**off_start_%s" % name, sz)


    @staticmethod
    def get_absolute_var(name, sz):
        #type: (str, int) -> z3.BitVecRef
        """Get the variable representing the actual address returned by the indexof"""
        # XXX: more verbose
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            raise ValueError("Cannot get abosolute address for copy start/end")

        return z3.BitVec(name, sz)


    @staticmethod
    def get_absolute_start_var(name, sz):
        #type: (str, int) -> z3.BitVecRef
        """Get is the variable representing the place the indexof is
        looking from (the src in `strstr(src, "hello")`)
        """
        # XXX: more verbose
        if name in (STRING_COPY_START_NAME, STRING_COPY_END_NAME):
            raise ValueError("Copy start/end do not have locations the indexof "
                             "is looking from")

        return z3.BitVec("**start_%s" % name, sz)


class SynthIndexOfInfo(IndexOfInfo):
    """IndexOfInfo for an indexof that didn't actually happen in a trace

    This means we don't have a concrete_value for it, since it never happened.
    Since concrete_values are only used for validation purposes, this is
    not a problem"""

    FAKE_STR_ADDR = 0xdeadbeef

    def __init__(self,
                 string_name: str,
                 needle: bytes,
                 start_expr: Callable[[], z3.BitVecRef]
                ) -> None:
        self.string_name = string_name
        self.needle = needle
        self.start_expr = start_expr
        self.string_expr = lambda: z3.BitVec(string_name, self.start_expr.size())
        self.concrete_value = None
        # It doesn't actually matter what this is as long as it's
        # consistent
        self.string_address = self.FAKE_STR_ADDR


ExprTy = TypeVar('ExprTy', z3.ExprRef, z3.BitVecRef, z3.BoolRef)

class DFSanExpr(Generic[ExprTy]):
    """A wrapper object around a z3 expression object"""

    # Expression can be expensive to parse, so we only do so when necessary
    # mypy doesn't like expression = LazyValue[ExprTy]("expressions") since
    # ExprTy is a TypeVar, so this is a workaround
    expression = LazyValue("expression") #type: LazyValue[ExprTy]

    # Finding the metadata involves getting all the variables in expression,
    # which is very expensive.
    _metadata = LazyValue[ts.IndexOfMetadata]("_metadata")

    def __init__(self, expression):
        #type: (Union[Callable[[], ExprTy], ExprTy]) -> None
        """Create a new DFSanExpr"""
        self.expression = expression
        self._metadata = lambda: self._init_metadata()

    @property
    def indexof_names(self):
        #type: () -> Iterable[str]
        return self._metadata.keys()

    def _init_metadata(self):
        #type: () -> ts.IndexOfMetadata
        """Given a dictionary of metadata for all index ofs, extract the
        metadata which is relevant to the the index ofs used in this expression

        Relevantly, this recurses through the metadata. So if the expression
        references index1, and index1's metadata references index2, metadata
        for both index1 and index2 will be included in the final dictionary
        """
        visited = set() #type: Set[str]
        # We can't call self.get_bv_variables, since it relies on self._metadata
        # already existing
        names_to_check = set(var.decl().name()
                             for var in Z3ExprUtils.get_bv_variables_for(self.expression))
        my_metadata = {}
        while names_to_check:
            name = names_to_check.pop()

            # If we have an expression that uses an offset, we want
            # to treat it as though it references the indexof itself,
            # since the offset is based off the indexof. The name of
            # an offset is just **off_<name of indexof>, so we remove
            # the `**off_`
            name = name.replace("**off_", "")

            if not name.startswith("**index"):
                continue
            if name in visited:
                continue
            visited.add(name)

            my_metadata[name] = Metadata.get_first_indexof_info_for(name)

            new_names = (var.decl().name()
                         for var in my_metadata[name].get_relevant_variables())
            names_to_check = names_to_check.union(new_names)

        return my_metadata


    def __str__(self):
        #type: () -> str
        """Return string representation

        We use sexpr instead of __str__ because __str__ can be super slow.

        Also z3's __str__() may be truncated if it's too long which can lead to
        unexpected consequences.
        """
        return self.expression.sexpr()


    def __repr__(self):
        #type: () -> str
        return self.expression.__repr__()


    def __eq__(self, other: object) -> bool:
        if not isinstance(other, DFSanExpr):
            return False

        # check actual equality, not generate a new
        # z3 object
        return self.expression.eq(other.expression)

    def __hash__(self):
        #type: () -> int
        return self.expression.__hash__()


    def get_bv_variables(self):
        #type: () -> Set[z3.BitVecRef]
        """Returns the variables used by this DFSanExpr

        Currently this means:
        - Variables in the base expression
        - Variables used by all metadata of the expression
          (which is currently just indexof info)
        """
        the_vars = Z3ExprUtils.get_bv_variables_for(self.expression)
        for md in self._metadata.values():
            the_vars = the_vars.union(md.get_relevant_variables())
        return the_vars


    def simple_str(self):
        #type: () -> str
        return self.expression.sexpr()


    def size(self):
        #type: () -> int
        return self.expression.size()


    def to_json(self):
        #type: () -> ts.DFSanExprJson
        """Returns a string representation of this object which can be put into json
        """
        return Z3ExprUtils.expr_to_json(self.expression)


    @staticmethod
    def from_json(json_in):
        #type: (ts.DFSanExprJson) -> DFSanExpr
        """Creates a DFSanExpr object from its json string representation
        """
        return DFSanExpr(lambda: Z3ExprUtils.expr_from_json(json_in))


def _dfsan_stacktrace(st: str) -> str:
    """Converts dfsan's stacktrace to the format used by our python code"""
    return "|".join(st)


def _dfsan_path(loc_dict: Any) -> str:
    """Creates a fake stacktrace out of the location information in the passed dict

    To minimize overhead, we don't always log the full stacktrace, and instead
    we log the basic location information that can be gathered at compile time.

    But for compatibility reasons, we still want this path to look like a typical
    program point
    """
    # If needed, it should be possible to log the function name at compile time
    # (see DISubprogram class in LLVM API).
    return "<no_exe>;%s@%d:<no_func>+0" % (loc_dict['path'], loc_dict['line'])


# ---------------------------------------------------------------------------
# z3_dictionary support for the new calcs format
#
# TODO: once all calcs files have been regenerated with the new
# dictionary-serializer, drop the old inlined-SMT2 fallback path entirely
# and only support the dictionary format here.
# ---------------------------------------------------------------------------

# Processed form of the z3_dictionary from the current calcs file.
# Built once per calcs file in _set_z3_dict; None when using inlined SMT2.
@dataclass
class _Z3DictCache:
    # Pre-joined preamble of all define-fun/declare-fun entries — built once,
    # reused by every _make_dict_*_smt2 call instead of joining 7k+ strings
    # once per constraint.
    preamble: str
    # name → SMT2 sort string — built once for O(1) _infer_dict_sort lookups
    # instead of a linear regex scan through all entries per constraint.
    sort_index: Dict[str, str]

_z3_dict_cache: Optional[_Z3DictCache] = None


def _set_z3_dict(entries: Optional[List[str]]) -> None:
    """Pre-process the z3_dictionary from the current calcs file (or clear it)."""
    global _z3_dict_cache
    if entries is None:
        _z3_dict_cache = None
        return

    preamble = '\n'.join(entries)

    sort_index: Dict[str, str] = {}
    define_re = re.compile(r'^\(define-fun (\S+) \(\) (.+)$')
    declare_re = re.compile(r'^\(declare-fun (\S+) \(\) (.+)\)$')
    for entry in entries:
        m = define_re.match(entry)
        if not m:
            m = declare_re.match(entry)
        if m:
            name = m.group(1)
            rest = m.group(2).strip()
            if rest.startswith('(_'):
                sort = rest[:rest.index(')') + 1]
            else:
                sort = rest.split()[0]
            sort_index[name] = sort

    _z3_dict_cache = _Z3DictCache(preamble=preamble, sort_index=sort_index)


def _infer_dict_sort(cache: _Z3DictCache, expr_str: str) -> Optional[str]:
    """Return the SMT2 sort string for expr_str using the z3_dictionary.

    Handles:
      - bitvector literals:  (_ bv<N> <width>)  →  (_ BitVec <width>)
      - node/variable names: O(1) lookup in the pre-built sort_index
    """
    expr_str = expr_str.strip()

    # Bitvector literal e.g. "(_ bv30 64)"
    m = re.match(r'^\(_ bv\d+ (\d+)\)$', expr_str)
    if m:
        return f'(_ BitVec {m.group(1)})'

    return cache.sort_index.get(expr_str)


def _make_dict_bv_smt2(cache: _Z3DictCache, expr_str: str, sort: str) -> str:
    """Build a full SMT2 string (in raw_z3_expression_bv format) from dict entries."""
    top = Z3ExprUtils.TOP_LEVEL_VAR_NAME
    return (
        cache.preamble
        + f'\n(declare-fun {top} () {sort})\n'
        + f'(assert (= {top} {expr_str}))\n'
    )


def _make_dict_bool_smt2(cache: _Z3DictCache, expr_str: str) -> str:
    """Build a full SMT2 string (in raw_z3_expression_bool format) from dict entries."""
    return cache.preamble + f'\n(assert {expr_str})\n'


def _dfsan_expression_bool(expr_in: str) -> 'DFSanExpr[z3.BoolRef]':
    # Capture cache state eagerly so the lazy lambda uses the right preamble
    # even if _z3_dict_cache changes before the lambda is invoked.
    captured = _z3_dict_cache
    if captured is not None:
        sort = _infer_dict_sort(captured, expr_in)
        # Build the SMT2 text inside the thunk: the preamble is ~500 KB and a
        # calcs file can hold ~1M constraints, so it must never be copied here.
        if sort is None or sort == 'Bool':
            return DFSanExpr(lambda: Z3ExprUtils.raw_z3_expression_bool(
                _make_dict_bool_smt2(captured, expr_in)))
        # BV expression in a bool context (e.g. `if (ptr)`) — wrap as != 0.
        def _bv_as_bool() -> z3.BoolRef:
            bv = Z3ExprUtils.raw_z3_expression_bv(
                _make_dict_bv_smt2(captured, expr_in, sort))
            return cast(z3.BoolRef, bv != z3.BitVecVal(0, bv.size()))
        return DFSanExpr(_bv_as_bool)
    return DFSanExpr(lambda: Z3ExprUtils.raw_z3_expression_bool(expr_in))


def _dfsan_expression_bv(expr_in: str) -> 'DFSanExpr[z3.BitVecRef]':
    # Capture cache state eagerly (see note above).
    captured = _z3_dict_cache
    if captured is not None:
        sort = _infer_dict_sort(captured, expr_in)
        if sort is None:
            raise ValueError(
                f"Cannot infer BV sort for expression {expr_in!r} "
                "from z3_dictionary"
            )
        return DFSanExpr(lambda: Z3ExprUtils.raw_z3_expression_bv(
            _make_dict_bv_smt2(captured, expr_in, sort)))
    return DFSanExpr(lambda: Z3ExprUtils.raw_z3_expression_bv(expr_in))


def _parse_malloc(malloc: ts.MallocSinkCalcsEntry) -> MallocSink:
    """Converts DFSan's on-disk malloc representation to its python-object form"""
    return MallocSink(_dfsan_stacktrace(malloc['stacktrace']),
                     _dfsan_expression_bv(malloc['expression']),
                     malloc['id'])

def _parse_access(access: ts.IndexSinkCalcsEntry) -> IndexSink:
    """Converts DFSan's on-disk access representation to its python-object form"""
    return IndexSink(
            _dfsan_path(access),
            BufferInfo(_dfsan_expression_bv(access['alloc_expr']),
                       access['base_addr'],
                       access['alloc_size']),
            _dfsan_expression_bv(access['index_expr']),
            access['in_loop'],
            access['id'])


def _parse_memtransfer(memtransfer: ts.MemtransferSinkCalcsEntry) -> MemtransferSink:
    """Converts DFSan's on-disk memtransfer representation to its python-object form"""
    return MemtransferSink(
            # For now we don't record stacktraces for memory transfers.
            _dfsan_path(memtransfer),
            BufferInfo(_dfsan_expression_bv(memtransfer['alloc_expr']),
                       memtransfer['base_addr'],
                       memtransfer['alloc_size']),
            _dfsan_expression_bv(memtransfer['index_expr']),
            _dfsan_expression_bv(memtransfer['size_expr']),
            memtransfer['transfer_size'],
            memtransfer['id'])


def _parse_data_sink(data_sink: ts.DataSinkCalcsEntry) -> DataSink:
    data: List[ts.DataSinkByte] = []
    for byte in data_sink['bytes']:
        data.append({'offset': byte['offset'],
                     'expr': _dfsan_expression_bv(byte['expr'])})

    if 'stacktrace' in data_sink:
        pp = _dfsan_stacktrace(data_sink['stacktrace'])
    else:
        pp = _dfsan_path(data_sink)

    return DataSink(
            pp,
            data,
            data_sink['address'],
            data_sink['size'],
            data_sink['id'])


def _parse_loop_access_sink(loop_sink: ts.LoopAccessSinkCalcsEntry) -> LoopAccessSink:
    return LoopAccessSink(
            # For now we don't record stacktraces for loop accesses.
            _dfsan_path(loop_sink),
            BufferInfo(_dfsan_expression_bv(loop_sink['alloc_expr']),
                       loop_sink['base_addr'],
                       loop_sink['alloc_size']),
            _dfsan_expression_bv(loop_sink['access_expr']),
            loop_sink['id'],
            observed_iters=loop_sink.get('observed_iters'),
            step_true_byte=loop_sink.get('step_true_byte'))


def _parse_input_sink(input_sink: ts.InputSinkCalcsEntry) -> InputSink:
    return InputSink(
            _dfsan_stacktrace(input_sink['stacktrace']),
            BufferInfo(_dfsan_expression_bv(input_sink['buffer_size_expr']),
                       input_sink['base_addr'],
                       input_sink['buffer_size']),
            _dfsan_expression_bv(input_sink['dest_expr']),
            _dfsan_expression_bv(input_sink['input_size_expr']),
            input_sink['input_size'],
            input_sink['id'])


def _parse_over_read(over_read: ts.OverReadSinkCalcsEntry) -> OverReadSink:
    return OverReadSink(
            # For now we don't record stacktraces for over_reads.
            _dfsan_path(over_read),
            BufferInfo(_dfsan_expression_bv(over_read['alloc_expr']),
                       over_read['base_addr'],
                       over_read['alloc_size']),
            _dfsan_expression_bv(over_read['index_expr']),
            _dfsan_expression_bv(over_read['size_expr']),
            over_read['transfer_size'],
            over_read['id'])

def _parse_string_sink(string_sink: ts.StringSinkCalcsEntry) -> StringSink:
    len_expr = None
    len_val = None

    if 'len_expr' in string_sink:
        len_expr = _dfsan_expression_bv(string_sink['len_expr'])
        len_val = string_sink['len']

    return StringSink(
            _dfsan_stacktrace(string_sink['stacktrace']),
            BufferInfo(_dfsan_expression_bv(string_sink['buffer_size_expr']),
                       string_sink['buffer_addr'],
                       string_sink['buffer_size']),
            _dfsan_expression_bv(string_sink['src_expr']),
            len_expr,
            len_val,
            string_sink['str_addr'],
            string_sink['string_name'],
            string_sink['id'])


def _parse_command_exec_sink(cmd_exec_sink: ts.CommandExecSinkCalcsEntry) -> CommandExecSink:
    buffer_size = cmd_exec_sink['buffer_len']
    command_expr = _dfsan_expression_bv(cmd_exec_sink['expr'])

    # BufferInfo wants an expression, but we don't manipulate
    # it for command execs, so it's just constant
    buffer_expr = z3.BitVecVal(buffer_size, command_expr.size())

    return CommandExecSink(
            _dfsan_stacktrace(cmd_exec_sink['stacktrace']),
            BufferInfo(DFSanExpr(buffer_expr),
                       cmd_exec_sink['buffer_address'],
                       buffer_size),
            command_expr,
            cmd_exec_sink['string_name'],
            cmd_exec_sink['command_address'],
            cmd_exec_sink['command_len'],
            b64decode(cmd_exec_sink['command']),
            cmd_exec_sink['id'])



def _parse_sink(sink):
    #type: (ts.SinkCalcsFileEntry) -> Sink
    """Convers DFSan's on-disk sinkits python-object form
    It figures out what kind of sink it is and calls the right function to do the
    actual work.

    If an unsupported sink type is passed, an exception is raised
    """
    if not 'sink_type' in sink:
        raise ValueError("No 'sink_type' key in passed dict: %r" % sink)

    sink_type = sink['sink_type']
    if sink_type == MallocSink.name:
        sink = cast(ts.MallocSinkCalcsEntry, sink)
        return _parse_malloc(sink)
    if sink_type == IndexSink.name:
        sink = cast(ts.IndexSinkCalcsEntry, sink)
        return _parse_access(sink)
    if sink_type == MemtransferSink.name:
        sink = cast(ts.MemtransferSinkCalcsEntry, sink)
        return _parse_memtransfer(sink)
    if sink_type == DataSink.name:
        sink = cast(ts.DataSinkCalcsEntry, sink)
        return _parse_data_sink(sink)
    if sink_type == LoopAccessSink.name:
        sink = cast(ts.LoopAccessSinkCalcsEntry, sink)
        return _parse_loop_access_sink(sink)
    if sink_type == InputSink.name:
        sink = cast(ts.InputSinkCalcsEntry, sink)
        return _parse_input_sink(sink)
    if sink_type == StringSink.name:
        sink = cast(ts.StringSinkCalcsEntry, sink)
        return _parse_string_sink(sink)
    if sink_type == OverReadSink.name:
        sink = cast(ts.OverReadSinkCalcsEntry, sink)
        return _parse_over_read(sink)
    if sink_type == CommandExecSink.name:
        sink = cast(ts.CommandExecSinkCalcsEntry, sink)
        return _parse_command_exec_sink(sink)
    raise NotImplementedError("Unknown sink type %s in sink %r" % (sink_type, sink))


def _parse_constraint(constraint: ts.ConstraintCalcsEntry) -> Constraint:
    """Converts DFSan's on-disk constraint representation to its python-object form"""

    if constraint['type'] == 'direction':
        # Direction-only record of an untainted branch (runtime
        # log_branch_ids): not a constraint.  Only the flipper's direction
        # scan reads these.
        return None  # type: ignore[return-value]

    if constraint['type'] == 'bool':
        return BranchConstraint(
            _dfsan_path(constraint),
            _dfsan_expression_bool(constraint['expression']),
            constraint['result'],
            constraint['id'],
            loop=constraint.get('loop'),
            exit_dir=constraint.get('exit_dir'),
            continuation=(_dfsan_expression_bool(constraint['continuation'])
                          if constraint.get('continuation') else None))

    if constraint['type'] == 'strcmp':
        return StrcmpConstraint(
            _dfsan_stacktrace(constraint['stacktrace']),
            b64decode(constraint['cmp_txt']),
            b64decode(constraint['tainted_txt']),
            constraint['tainted_str_name'],
            _dfsan_expression_bv(constraint['tainted_str_expr']),
            constraint['fn_name'],
            constraint['id'])

    if constraint['type'] == 'switch':
        return SwitchConstraint(
            _dfsan_path(constraint),
            _dfsan_expression_bv(constraint['expression']),
            constraint['value'],
            constraint['cases'],
            constraint['id'],
            loop=constraint.get('loop'),
            exit_cases=constraint.get('exit_cases'),
            default_exits=constraint.get('default_exits'),
        )

    if constraint['type'] == 'getenv':
        return GetenvConstraint(
            _dfsan_stacktrace(constraint['stacktrace']),
            b64decode(constraint['var_name']),
            b64decode(constraint['result']),
            constraint['id'])

    ac2_logging.logger("dfsan").critical("Don't know how to parse constraint: %s", constraint)
    return None


def _parse_critical_bytes(cbs):
    #type: (ts.CbFileEntry) -> ts.Cbs
    """Parses a critical bytes on-disk dictionary

    Returns a dictionary with the following keys:
    - sinktype: a Sink class
    - cbs: the critical bytes as a list of tuples [start, end]
    - loc: sink location
    """
    return {'sinktype': Sink.from_sink_name(cbs['sink_type']),
            'cbs': [(r['start'], r['end']) for r in cbs['cbs']],
            'loc': _dfsan_path(cbs) if not 'stacktrace' in cbs
                                    else _dfsan_stacktrace(cbs['stacktrace']),
    }


def get_sinks_raw(calcs_file):
    #type: (IO[str]) -> Iterable[Sink]
    """Returns an iterator with the sinks from the passed dfsan calcs file

    After converting them into the tuples we use everywhere else in the code.

    calcs_file is a file-like object.

    Constraints associated with the sinks are NOT returned. If you
    need those, call get_ordered_constraints
    """
    calcs = json.load(calcs_file)
    _set_z3_dict(calcs.get('z3_dictionary'))
    Metadata.init_from_calcs(calcs)

    if 'sinks' not in calcs or not calcs['sinks']:
        return iter([])

    return (_parse_sink(sink) for sink in calcs['sinks'])


def get_ordered_constraints(filename: str,
                            stop_at_pp: Optional[str]=None,
                            constraint_limit: Optional[int]=None,
                            constraint_start: Optional[int]=None,
                            require_extra_only: bool=False,
                           ) -> List[PointOfInterest]:
    """Reads sinks and constraints from the passed dfsan calcs file

    Only implementation of GetBranchesFn currently used.

    Converts them into the tuples we use everywhere else in the code.

    Assuming there are only mallocs and their constraints, the calcs file
    will be returned as:
    [sink1's constraints, sink1, sink2's constraints, sink2, ...]
    To match execution orde

    constraint_start: skip the first N constraints without parsing them.
    Whole sinks whose constraints all fall before constraint_start are
    skipped using len() — no _parse_constraint calls — so jumping to a
    late index is O(sinks) rather than O(constraints).

    constraint_limit: stop once this many total constraints have been
    collected (absolute index, not relative to constraint_start).

    require_extra_only: if True, raise ValueError if the calcs file
    contains any sinks (i.e. only 'extra' constraints are expected).
    """
    logger = ac2_logging.logger("dfsan")

    with open_maybe_gzip(filename) as F:
        calcs = json.load(F)
    _set_z3_dict(calcs.get('z3_dictionary'))
    Metadata.init_from_calcs(calcs)

    if require_extra_only and calcs.get('sinks'):
        raise ValueError("Calcs file %s contains sinks, but only 'extra' constraints are expected" % filename)

    results: List[PointOfInterest] = []
    constraint_count = 0
    start = constraint_start if constraint_start is not None else 0

    sinks = calcs['sinks']
    if sinks:
        for sink in sinks:
            raw_constraints = sink['constraints']
            # Fast-skip entire sinks before constraint_start using len() —
            # no parsing needed. len() is used as a proxy for valid constraint
            # count; _parse_constraint returning None is negligible in practice.
            if constraint_count + len(raw_constraints) <= start:
                constraint_count += len(raw_constraints)
                continue
            for constraint in raw_constraints:
                if constraint_count < start:
                    constraint_count += 1
                    continue
                obj = _parse_constraint(constraint)
                if obj is None:
                    continue
                results.append(obj)
                constraint_count += 1
                if constraint_limit is not None and constraint_count >= constraint_limit:
                    return results
            results.append(_parse_sink(sink))
            if stop_at_pp:
                if results[-1].ppt == stop_at_pp:
                    logger.debug("Found pp to stop at: %s", stop_at_pp)
                    return results

    if stop_at_pp:
        logger.warning("Didn't find PP to stop at: %s", stop_at_pp)

    # see if we have branches after the last sink. We don't read those
    # if we stopped due to stop_at_pp tho.
    if 'extra' in calcs:
        for constraint in calcs['extra']:
            if constraint_count < start:
                constraint_count += 1
                continue
            obj = _parse_constraint(constraint)
            if obj is None:
                continue
            results.append(obj)
            constraint_count += 1
            if constraint_limit is not None and constraint_count >= constraint_limit:
                return results

    return results


def get_critical_bytes(filename: str,
                       stop_at_pp: Optional[Tuple[Type[Sink], str]]=None
                      ) -> List[ts.Cbs]:
    """Reads critcal bytes from the passed file

    Returns them as a list of dictionaries. See _parse_critical_bytes
    for the details.

    stop_at_pp is a tuple with two elements:
    - sink type
    - sink program point

    if not none, we will stop reading the critical bytes when the parsed sink
    matches those. for the program point, "matching" means "the string you passed
    is contained in the program point for the sink". you could do this:
    - to avoid parsing the whole critical bytes file
    - to avoid having to find the sink of interest since you'll know it should be
      the last one
    - as a sanity check: if the sink you're interested is not the last one
      in the list, you can bail out.
    and perhaps many more?
    """
    logger = ac2_logging.logger("dfsan")

    with open_maybe_gzip(filename) as F:
        cbs = json.load(F)

    sinks = cbs['sinks']
    if not sinks:
        logger.warning("No sinks in passed critical bytes file: %s", filename)
        return []

    if not stop_at_pp:
        return [_parse_critical_bytes(sink) for sink in sinks]

    results = []
    for sink in sinks:
        results.append(_parse_critical_bytes(sink))
        if results[-1]['sinktype'] == stop_at_pp[0] and \
           results[-1]['loc'] == stop_at_pp[1]:
            logger.debug("Found pp to stop at: %s", stop_at_pp)
            return results

    logger.warning("Didn't find PP to stop at: %s", stop_at_pp)
    return results
