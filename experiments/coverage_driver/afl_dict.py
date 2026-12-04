"""An afl-fuzz dictionary (-x) from the string literals of the program under test.

2026-11-20: the AFL++ arm ran without a dictionary, so keyword-gated code stayed
closed to it: lil's command names, lodepng's chunk names and hiredis's "subscribe"
never occur in the AFL++ corpora, and the directions behind them were left to the
later stages.  The tokens are read from the DFSan build's bitcode (the measurement
instance's bytecode folder), so nothing is written by hand and no AFL rebuild is
needed.  AFL_LLVM_DICT2FILE was not used: it only sees constants passed straight to
a compare function, which misses names kept in tables (lil registers its commands
by name and finds them through a hash map; lodepng compares chunk names in a
helper of its own).
"""
import os
import re
import subprocess
from typing import Iterable, List, Optional

MIN_LEN = 2
MAX_LEN = 32          # afl-fuzz refuses tokens over 128 bytes; long literals are messages, not keywords

# @.str.3 = private unnamed_addr constant [5 x i8] c"IDAT\00", align 1
_CONST = re.compile(rb'constant \[\d+ x i8\] c"((?:[^"\\]|\\[0-9A-Fa-f]{2})*)"')
_ESC = re.compile(rb'\\([0-9A-Fa-f]{2})')


def tokens_from_ll(text: bytes) -> List[bytes]:
    """The i8 array constants of one module's textual IR, as dictionary tokens."""
    out = []
    for m in _CONST.finditer(text):
        raw = _ESC.sub(lambda e: bytes([int(e.group(1), 16)]), m.group(1))
        if raw.endswith(b'\0'):
            raw = raw[:-1]
        if MIN_LEN <= len(raw) <= MAX_LEN and b'\0' not in raw:
            out.append(raw)
    return out


def tokens_from_bitcode(bytecode_dir: str, llvm_dis: str) -> List[bytes]:
    """Every string literal of the bitcode modules in *bytecode_dir*, sorted, each once."""
    seen = set()
    for name in sorted(os.listdir(bytecode_dir)):
        path = os.path.join(bytecode_dir, name)
        if not os.path.isfile(path):
            continue
        proc = subprocess.run([llvm_dis, '-o', '-', path], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=False)
        if proc.returncode == 0:
            seen.update(tokens_from_ll(proc.stdout))
    return sorted(seen)


def _quote(tok: bytes) -> str:
    return '"' + ''.join(chr(b) if 0x20 <= b < 0x7f and b not in (0x22, 0x5c) else '\\x%02x' % b
                         for b in tok) + '"'


def write_dict(tokens: Iterable[bytes], path: str) -> int:
    """Write *tokens* in afl-fuzz's dictionary format; returns how many."""
    toks = list(tokens)
    with open(path, 'w') as f:
        for t in toks:
            f.write(_quote(t) + '\n')
    return len(toks)


def build(bytecode_dir: str, llvm_dis: str, path: str) -> Optional[int]:
    """Dictionary for the program whose bitcode is in *bytecode_dir*; None when there is none to read."""
    if not os.path.isdir(bytecode_dir) or not os.path.exists(llvm_dis):
        return None
    toks = tokens_from_bitcode(bytecode_dir, llvm_dis)
    if not toks:
        return None
    return write_dict(toks, path)
