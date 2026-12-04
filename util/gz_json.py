"""Read JSON files that may be gzip-compressed

dfsan_parse writes gzip when its -output name ends in .gz.  These helpers
decide by the file's first two bytes, not by its name, so plain and gzip
files can share a name.

Standard library only: the analysis scripts import this without z3.
"""
import gzip
import io
import json
import os
from typing import Any, IO, cast

GZIP_MAGIC = b'\x1f\x8b'


def is_gzip(path: str) -> bool:
    """True if the file at path starts with the gzip magic bytes"""
    with open(path, 'rb') as probe:
        return probe.read(2) == GZIP_MAGIC


class _GzipText(io.TextIOWrapper):
    """Text view of a gzip file; a truncated stream reads as ValueError

    Callers already treat ValueError as a bad JSON file, so a cut-off
    gzip file is handled like a cut-off plain one.
    """
    def read(self, size: Any = -1) -> str:
        try:
            return super().read(size)
        except EOFError as exc:
            raise ValueError("truncated gzip file: %s" % exc) from exc


def open_maybe_gzip(path: str, **kwargs: Any) -> IO[str]:
    """Opens a plain or gzip-compressed text file for reading

    dfsan_parse writes gzip when its -output name ends in .gz.  The choice
    here is made from the file's first two bytes, not from its name, so
    plain files keep working whatever they are called.
    """
    if is_gzip(path):
        return _GzipText(cast(IO[bytes], gzip.open(path, 'rb')), **kwargs)
    return open(path, 'r', **kwargs)


def load_maybe_gzip(path: str, **kwargs: Any) -> Any:
    """Loads plain or gzip-compressed JSON from path, with no object hooks

    This is the raw load for dfsan_parse output (calcs, critical bytes).
    A truncated file of either kind raises ValueError.
    """
    with open_maybe_gzip(path) as fp:
        return json.load(fp, **kwargs)


def json_file_complete(path: str) -> bool:
    """Cheap check that a JSON object file was not cut off mid-write

    Plain: the tail must close the object.  Gzip: the stream must read to
    its trailer, which fails on a truncated file.
    """
    try:
        if is_gzip(path):
            with gzip.open(path, 'rb') as gz:
                tail = b''
                while True:
                    chunk = gz.read(1 << 20)
                    if not chunk:
                        break
                    tail = (tail + chunk)[-64:]
        else:
            with open(path, 'rb') as f:
                f.seek(-min(64, os.path.getsize(path)), os.SEEK_END)
                tail = f.read()
    except (OSError, EOFError):
        return False
    return tail.rstrip().endswith(b'}')
