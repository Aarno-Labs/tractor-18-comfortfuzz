"""Start from nothing: synthesise a first input when no seed corpus exists.

Concolic execution needs *a* concrete run, not a good one.  A file of zero
bytes is a perfectly valid starting point -- it produces a short constraint
trace, and flipping the first constraint produces a longer one.

The one real obstacle is file length.  Taint labels are attached to file
offsets, so a branch that reads byte 40 can never be constrained by a 4-byte
input: the byte simply does not exist to be tainted.  DIODE models this with
symbolic ``file_size_*`` variables (see ``_minimize_file_size_vars`` in
flipper_util/solver.py and ``_do_file_size_mutation`` in util/file_mutators.py),
so the solver can grow the file when a constraint demands it.

That handles growth *once execution has reached a size-dependent branch*.  It
does not help when the very first run is so short the program bails before any
tainted branch executes at all -- there is no constraint to flip.  Hence the
size ladder: keep doubling the starting size until a run yields constraints.
"""
import os

from typing import List, Optional


FILL_PATTERNS = {
    'zero': b'\x00',
    'ones': b'\xff',
    'ascii': b'A',
    'ramp': None,   # 0x00,0x01,0x02,... distinct bytes taint-track individually
}


def make_input(path: str, size: int, fill: str = 'zero') -> str:
    """Write a synthetic starting input of *size* bytes."""
    if fill == 'ramp':
        data = bytes((i % 256) for i in range(size))
    else:
        unit = FILL_PATTERNS.get(fill)
        if unit is None:
            raise ValueError("Unknown fill pattern %r" % fill)
        data = unit * size
    with open(path, 'wb') as f:
        f.write(data)
    return path


def size_ladder(start: int = 4, cap: int = 4096) -> List[int]:
    """Sizes to try, smallest first.

    Small inputs are strictly better when they work: fewer bytes means fewer
    taint labels, shorter traces and smaller formulas.  We only grow because a
    too-small input yields no constraints to work with.
    """
    sizes = []
    n = max(1, start)
    while n <= cap:
        sizes.append(n)
        n *= 2
    return sizes


def bootstrap(out_dir: str,
              ext: str,
              probe,
              start: int = 4,
              cap: int = 4096,
              fill: str = 'ramp',
              logger=None) -> Optional[str]:
    """Find the smallest synthetic input that produces a usable constraint trace.

    *probe* is called with a file path and must return the number of tainted
    constraints that input produced.  Returns the path of the first input that
    produced any, or None if the ladder was exhausted.

    'ramp' is the default fill because distinct byte values keep the solver from
    conflating offsets that a uniform fill would make interchangeable.
    """
    os.makedirs(out_dir, exist_ok=True)
    for size in size_ladder(start, cap):
        path = os.path.join(out_dir, "bootstrap_%04d.%s" % (size, ext))
        make_input(path, size, fill)
        n = probe(path)
        if logger:
            logger.info("Bootstrap probe: %d bytes -> %d tainted constraints", size, n)
        if n > 0:
            return path
        os.remove(path)
    return None


def extend(seed_file: str, out_path: str, extra: int, fill: str = 'ramp') -> str:
    """Append *extra* bytes to *seed_file*.

    This is the missing move in a byte-mutating concolic search. Taint labels
    attach to file offsets, so a byte past EOF is never tainted, never appears
    in a predicate, and therefore never produces a constraint the solver could
    be asked to satisfy. Length growth is not merely biased against by
    ``_minimize_file_size_vars`` -- it is invisible to the search, because
    nothing on the path ever mentions the bytes that do not exist yet.

    Synthesising a *larger* fresh input does not fix that either: a longer
    uniform buffer fails the target's first validation gate at exactly the same
    place as a short one. Observed on binn, where a 512-byte ramp reached the
    same 22 sites as a 64-byte one.

    Extending an input that already got deep is what works: the prefix keeps
    whatever validation progress the solver won, and the appended offsets show
    up as fresh taint labels on that same path, yielding new constraints.
    """
    with open(seed_file, 'rb') as f:
        data = f.read()
    if fill == 'ramp':
        tail = bytes(((len(data) + i) % 256) for i in range(extra))
    else:
        tail = FILL_PATTERNS.get(fill, b'\x00') * extra
    with open(out_path, 'wb') as f:
        f.write(data + tail)
    return out_path
