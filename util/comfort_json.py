#!/usr/bin/env python
"""Module to do json serialization

It knows how to read and write the objects that we need to serialize:
    - constraint tuples
    - z3 expressions

It implements custom functions that hook into the standard json encoder and
decoder to serialize those objects.

Only works with simplejson. Will not work with the stock json module.

Example run:
    >>> from comfort_json import json_dumps, json_loads
    # Only works for non-dfsan tuples because of z3 equality weirdness
    >>> json_loads(json_dumps(filtered['branches'])) == filtered['branches']
    True
"""
from __future__ import annotations
from base64 import (
    b64decode,
    b64encode
)

import os
from util.utils import get_all_descendants
# Plain-or-gzip readers for dfsan_parse output; re-exported for callers.
from util.gz_json import (  # noqa: F401
    GZIP_MAGIC,
    is_gzip,
    json_file_complete,
    load_maybe_gzip,
    open_maybe_gzip,
)
import z3

# Only simplejson allows us to customize serialization like we need to
from simplejson import (
    dump as json_dump,
    dumps as json_dumps,
    load as json_load,
    loads as json_loads,
)

from util.dfsan import DFSanExpr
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
    BranchConstraint,
    BufferInfo,
    PointOfInterest
)
from typing import (
    Any, IO, Iterable, Dict, List, cast, Union
)
import util.types as ts
from util.metadata import Metadata

def dump(obj, fp, **kwargs):
    #type: (Any, IO[str], Any) -> None
    """Dumps a json-encoded version of obj to the passed file

    Wrapper around simplejson.dumps which sets the right arguments
    to serialize our objects.
    """
    if 'indent' not in kwargs:
        kwargs['indent'] = 2
    json_dump(obj, fp,
              default=comfort_json_encoder,
              namedtuple_as_object=True,
              tuple_as_array=False,
              **kwargs)


def dumps(obj, **kwargs):
    #type: (Any, Any) -> str
    """Encodes the passed obj to a json string

    Wrapper around simplejson.dumps which sets the right arguments
    to serialize our objects.

    Returns a string
    """
    if 'indent' not in kwargs:
        kwargs['indent'] = 2
    return json_dumps(obj,
                      default=comfort_json_encoder,
                      namedtuple_as_object=True,
                      tuple_as_array=False,
                      **kwargs)


def decode_metadata(in_dict):
    """Parse a json file and just extract the metadata

    This is stupid, but:
    When we call json_load with comfort_json_decoder as the hook,
    we create the DFSanExpr objects as they're loaded. Unfortunately,
    python loads json from the bottom up, so they are loaded before the
    global metadata is. This obviously causes issues. The fix is to just
    load the metadata before anything else
    """
    if 'index_of_metadata' in in_dict:
        assert 'string_metadata' in in_dict, \
                "Have index_of_metadata without string_metadata"
        Metadata.init_from_noncalcs(in_dict)

    # We don't actually use the parsed value here -- the important
    # part is that we initialize the metadata
    return in_dict


def load(fp, **kwargs):
    #type: (IO[str], Any) -> Any
    """Decodes the json contents of the passed file

    Wrapper around simplejson.load which sets an object hook
    to convert our serialized objects back to their original
    form.
    """

    # This is STUPID, but there's no way around it. See
    # decode_metadata for an explanation
    loc = fp.tell()
    json_load(fp, object_hook=decode_metadata, **kwargs)
    fp.seek(loc)
    return json_load(fp, object_hook=comfort_json_decoder, **kwargs)


def loads(s: str, **kwargs: Any) -> Any:
    """Decodes the json contents of the passed string

    Wrapper around simplejson.loads which sets an object hook
    to convert our serialized objects back to their original
    form.
    """

    # This is STUPID, but there's no way around it. See
    # decode_metadata for an explanation
    json_loads(s, object_hook=decode_metadata, **kwargs)

    return json_loads(s, object_hook=comfort_json_decoder, **kwargs)


def comfort_json_encoder(obj):
    """Called when simplejson doesn't know how to encode an object

    It provides json encoding for:
    - sinks/branches
    - objects which implement a to_json method, e.g. DFSanExpr
    """
    # XXX: should we do this for namedtuples?
    # they would need to make sure to document the type of expression,
    # and that they came from a namedtuple so we can recreate them
    # on the decoding side. Perhaps we can do this inside poi_to_dict
    # instead.
    #if hasattr(obj, '_asdict'):
        #return obj._asdict()

    if isinstance(obj, PointOfInterest):
        return poi_to_dict(obj)

    if hasattr(obj, 'to_json'):
        return obj.to_json()

    raise TypeError("Obj of type %s is not JSON serializable: %r" %
                    (type(obj), obj))


def poi_to_dict(poi: PointOfInterest) -> Dict[str, Any]:
    """Encodes the passed point of interest to JSON

    It can be a constraint, malloc, index expr, etc. We will
    encode it as a dict so we can figure out at decode time how to
    read back the expression field

    Returns the dict that we want to encode. The JSON encoder
    will take care of converting that to a string.
    """

    out_dict = {'from_tuple': True,
                'type': poi.name,
                'pp': poi.ppt,
                'id': poi.guid}

    if isinstance(poi, BranchConstraint):
        out_dict.update({'expr': poi.expr,
                         'taken': poi.taken})
    elif isinstance(poi, MallocSink):
        out_dict.update({'expr': poi.alloc_expr})
    elif isinstance(poi, IndexSink):
        out_dict.update({'alloc_expr': poi.buffer_info.size_expr,
                         'access_expr': poi.index_expr,
                         'base_addr': poi.buffer_info.address,
                         'in_loop': poi.in_loop,
                         'alloc_size': poi.buffer_info.size})
    elif isinstance(poi, MemtransferSink):
        out_dict.update({'alloc_expr': poi.buffer_info.size_expr,
                         'access_expr': poi.index_expr,
                         'size_expr': poi.size_expr,
                         'base_addr': poi.buffer_info.address,
                         'alloc_size': poi.buffer_info.size,
                         'transfer_size': poi.transfer_size})
    elif isinstance(poi, DataSink):
        out_dict.update({'bytes': poi.data,
                         'address': poi.address,
                         'size': poi.size})
    elif isinstance(poi, LoopAccessSink):
        out_dict.update({'alloc_expr': poi.buffer_info.size_expr,
                         'access_expr': poi.access_expr,
                         'base_addr': poi.buffer_info.address,
                         'alloc_size': poi.buffer_info.size})
    elif isinstance(poi, InputSink):
        out_dict.update({'buffer_size_expr': poi.buffer_info.size_expr,
                         'dest_expr': poi.index_expr,
                         'input_size_expr': poi.size_expr,
                         'base_addr': poi.buffer_info.address,
                         'buffer_size': poi.buffer_info.size,
                         'input_size': poi.transfer_size})
    elif isinstance(poi, StringSink):
        out_dict.update({'buffer_size_expr': poi.buffer_info.size_expr,
                         'src_expr': poi.start_offset_expr,
                         'buffer_addr': poi.buffer_info.address,
                         'buffer_size': poi.buffer_info.size,
                         'len_expr': poi.len_expr,
                         'len_val': poi.len_val,
                         'str_addr': poi.str_addr,
                         'string_name': poi.string_name})
    elif isinstance(poi, OverReadSink):
        out_dict.update({'alloc_expr': poi.buffer_info.size_expr,
                         'access_expr': poi.index_expr,
                         'size_expr': poi.size_expr,
                         'base_addr': poi.buffer_info.address,
                         'transfer_size': poi.transfer_size,
                         'alloc_size': poi.buffer_info.size})
    elif isinstance(poi, CommandExecSink):
        out_dict.update({'expr': poi.command_expr,
                         'string_name': poi.string_name,
                         'command_address': poi.command_addr,
                         'command_len': poi.command_len,
                         'command': b64encode(poi.command),
                         'buffer_address': poi.buffer_info.address,
                         'buffer_len': poi.buffer_info.size})
    else:
        raise NotImplementedError("Unknown point of interest type %s for %s" % (poi.name, poi))

    return out_dict


def comfort_json_decoder(in_dict: Dict[str, Any]) -> Union[Dict[str, Any], PointOfInterest]:
    """Converts the passed dictionary back to a python object

    The following is true:
    comfort_json_decoder(poi_to_json(poi)) == poi
    """
    if 'from_tuple' not in in_dict:
        return in_dict

    if in_dict['type'] == MallocSink.name:
        expr = DFSanExpr.from_json(in_dict['expr'])
        return MallocSink(
                in_dict['pp'],
                expr,
                in_dict['id'])

    elif in_dict['type'] == 'branch':
        expr = DFSanExpr.from_json(in_dict['expr'])
        return BranchConstraint(
                in_dict['pp'],
                expr,
                in_dict['taken'],
                in_dict['id'])

    elif in_dict['type'] == IndexSink.name:
        alloc_expr = DFSanExpr.from_json(in_dict['alloc_expr'])
        access_expr = DFSanExpr.from_json(in_dict['access_expr'])
        return IndexSink(
                in_dict['pp'],
                BufferInfo(alloc_expr,
                           in_dict['base_addr'],
                           in_dict['alloc_size']),
                access_expr,
                in_dict['in_loop'],
                in_dict['id'])

    elif in_dict['type'] == MemtransferSink.name:
        alloc_expr = DFSanExpr.from_json(in_dict['alloc_expr'])
        access_expr = DFSanExpr.from_json(in_dict['access_expr'])
        size_expr = DFSanExpr.from_json(in_dict['size_expr'])
        return MemtransferSink(
                in_dict['pp'],
                BufferInfo(alloc_expr,
                           in_dict['base_addr'],
                           in_dict['alloc_size']),
                access_expr,
                size_expr,
                in_dict['transfer_size'],
                in_dict['id'])

    elif in_dict['type'] == DataSink.name:
        data: List[ts.DataByte] = []
        for byte in in_dict['bytes']:
            byte_info = cast(ts.CharExpr,
                             {'offset': byte['offset'],
                              'expr': DFSanExpr.from_json(byte['expr'])})
            data.append(byte_info)
        return DataSink(
                in_dict['pp'],
                data,
                in_dict['address'],
                in_dict['size'],
                in_dict['id'])

    elif in_dict['type'] == LoopAccessSink.name:
        alloc_expr = DFSanExpr.from_json(in_dict['alloc_expr'])
        access_expr = DFSanExpr.from_json(in_dict['access_expr'])
        return LoopAccessSink(
                in_dict['pp'],
                BufferInfo(alloc_expr,
                           in_dict['base_addr'],
                           in_dict['alloc_size']),
                access_expr,
                in_dict['id'])

    elif in_dict['type'] == InputSink.name:
        buffer_size_expr = DFSanExpr.from_json(in_dict['buffer_size_expr'])
        dest_expr = DFSanExpr.from_json(in_dict['dest_expr'])
        input_size_expr = DFSanExpr.from_json(in_dict['input_size_expr'])
        return InputSink(
                in_dict['pp'],
                BufferInfo(buffer_size_expr,
                           in_dict['base_addr'],
                           in_dict['buffer_size']),
                dest_expr,
                input_size_expr,
                in_dict['input_size'],
                in_dict['id'])

    elif in_dict['type'] == StringSink.name:
        buffer_size_expr = DFSanExpr.from_json(in_dict['buffer_size_expr'])
        len_expr = DFSanExpr.from_json(in_dict['len_expr']) if in_dict['len_expr'] else None
        src_expr = DFSanExpr.from_json(in_dict['src_expr'])
        return StringSink(
                in_dict['pp'],
                BufferInfo(
                    buffer_size_expr,
                    in_dict['buffer_addr'],
                    in_dict['buffer_size']
                ),
                src_expr,
                len_expr,
                in_dict['len_val'],
                in_dict['str_addr'],
                in_dict['string_name'],
                in_dict['id'])

    elif in_dict['type'] == OverReadSink.name:
        alloc_expr = DFSanExpr.from_json(in_dict['alloc_expr'])
        access_expr = DFSanExpr.from_json(in_dict['access_expr'])
        size_expr = DFSanExpr.from_json(in_dict['size_expr'])
        return OverReadSink(
                in_dict['pp'],
                BufferInfo(alloc_expr,
                           in_dict['base_addr'],
                           in_dict['alloc_size']),
                access_expr,
                size_expr,
                in_dict['transfer_size'],
                in_dict['id'])

    elif in_dict['type'] == CommandExecSink.name:
        expr = DFSanExpr.from_json(in_dict['expr'])

        # BufferInfo wants an expression, but we don't manipulate
        # it for command execs, so it's just constant
        buffer_expr = DFSanExpr(z3.BitVecVal(in_dict['buffer_len'], expr.size()))

        return CommandExecSink(
                in_dict['pp'],
                BufferInfo(buffer_expr,
                           in_dict['buffer_address'],
                           in_dict['buffer_len']),
                expr,
                in_dict['string_name'],
                in_dict['command_address'],
                in_dict['command_len'],
                b64decode(in_dict['command']),
                in_dict['id'])
    else:
        raise NotImplementedError("Unknown type in json %s" % in_dict['type'])


class DefaultSerialized:
    """Inherit from this to automagically json-serialize/unserialize your objects

    Only works if you're not doing any pre-processing, although I think it
    could be extended to accept pre-processing

    When storing to json, takes all the attributes of the object (obj.__dict__)
    and saves them, along with a "type" attribute, which is the name of the class

    When loading from json, if the dictionary it's loading has a "type" attribute,
    and that "type" is a descendent of DefaultSerialized, it will remove
    the "type" field, and initialize the object with all of its attributes

    So this only works if an object takes all its attributes in its constructor

    Use load/dump_default_serialized to load/store them
    """
    def for_json(self) -> Dict[str, str]:
        """Serialize to json

        Add a 'type' field, which is read by from_json to figure out what to
        instantiate

        XXX: Automatically turn Set/FrozenSet into lists -- tuples are already
        done automatically
        """
        out = self.__dict__.copy()

        # If this is a dataclass, we don't want to serialize anything
        # that isn't supposed to be repr-d
        dataclass_fields = getattr(self.__class__, '__dataclass_fields__', None)
        if dataclass_fields is not None:
            for (k, v) in dataclass_fields.items():
                if not v.repr:
                    try:
                        del out[k]
                    except:
                        pass

        # json won't let us output non-list, non-dict collections, so we turn
        # everything into a list or dict. The original type will be recovered
        # from type info in from_json
        for k, v in list(out.items()):
            if isinstance(v, str) or isinstance(v, bytes):
                pass
            elif isinstance(v, Dict):
                if not isinstance(v, dict):
                    out[k] = dict(v)
            elif isinstance(v, Iterable):
                if not isinstance(v, list):
                    out[k] = list(out[k])

        out["type"] = self.__class__.__qualname__
        return out


    @staticmethod
    def from_json(in_dict: Dict[str, str]) -> Any:
        """Serialize from json

        If in_dict has a "type" entry that that type is a descendent of DefaultSerialized,
        instantiate the object as that type

        If the object-to-be-instantiated has Set, FrozenSet, or Tuple/Sequence fields,
        the json lists that represent them will be turned back into the correct type
        XXX: Do this recursively

        Otherwise return the unmodified in_dict, since that's what from_json methods
        are supposed to return if they're inaplicable
        """
        if 'from_tuple' in in_dict:
            return comfort_json_decoder(in_dict)

        if not 'type' in in_dict:
            return in_dict

        ts = get_all_descendants(DefaultSerialized)
        match_types = [t for t in ts if t.__qualname__ == in_dict['type']]
        if not match_types:
            return in_dict

        del in_dict['type']

        assert len(match_types) == 1
        kls = match_types[0]

        # Fix (some of XXX: should do this recursively for
        # everything) our types: If the class is annotated
        # to have (say) a Set field, we want to re-initialize
        # that as a Set. Since we have to export all iterables as
        # lists, we use the class type information to re-figure-out
        # what they should be when we read them
        types = kls.__init__.__annotations__
        fields = {}
        for (k, v) in in_dict.items():
            if (k not in types or
                not isinstance(v, list)):
                fields[k] = v
                continue
            if (types[k].startswith('Tuple')
                or types[k].startswith('Sequence')):
                fields[k] = tuple(v)
            elif types[k].startswith('Set'):
                fields[k] = set(v)
            elif types[k].startswith('FrozenSet'):
                fields[k] = frozenset(v)
            else:
                fields[k] = v

        obj: DefaultSerialized = kls(**fields)
        return obj


def load_default_serialized(fp: IO[str], **kwargs: Any) -> Any:
    """If you're using DefaultSerialized, use this to load json"""
    return json_load(fp, object_hook=DefaultSerialized.from_json, **kwargs)


def dump_default_serialized(obj: Any, fp: IO[str], **kwargs: Any) -> None:
    """If you're using DefaultSerialized, use this to dump json"""
    return json_dump(obj,
                     fp,
                     for_json=True,
                     default=comfort_json_encoder,
                     indent=2,
                     **kwargs
                    )
