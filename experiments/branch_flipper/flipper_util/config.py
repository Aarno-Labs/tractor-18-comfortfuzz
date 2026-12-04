from dataclasses import dataclass
from typing import List, Optional, NamedTuple, Union

from util.sinks import (
    IndexSink,
    MemtransferSink,
    Constraint,
)

import util.types as ts


SUPPORTED_SINK_TYPES = (IndexSink, MemtransferSink)
SupportedSink = Union[IndexSink, MemtransferSink]


class BranchFlipResult(NamedTuple):
    flipped_branch: bool
    assignment: Optional[ts.Assignment]
    constraints: List[Constraint]
    solver: Optional[bool]  # True when SAT solution was found; None otherwise
    # What Z3 actually answered on the last solve: 'sat', 'unsat' or 'unknown'
    # (timeout / gave up).  None when no solve happened (a guard bailed first).
    # Z3's check().r is 1/-1/0; collapsing -1 and 0 into one "no assignment"
    # bucket let solver timeouts be recorded -- and now persisted -- as proofs
    # of unsatisfiability, so the distinction is carried explicitly.
    solver_status: Optional[str] = None
    # Set by the forward repair: the final input that flipped the branch.
    # When present, ``assignment`` is relative to an intermediate input, not
    # to the caller's seed, so callers must use this file instead of
    # re-applying the assignment to the seed.
    input_file: Optional[str] = None
    # The divergence repair stopped because the rerun diverged at a
    # constraint it had already enforced.  Every enforced constraint is hard,
    # so the solver did not break it: the rerun's dynamic occurrences of that
    # site no longer line up with the seed trace's, i.e. the assignment
    # reshaped the input (libgit2 download-refs: a changed phase length
    # re-cuts the pkt-line stream and the k-th hex-digit test reads other
    # bytes).  The assignment is still a sound input; from its own trace the
    # target's prefix lines up again, so the driver re-seeds from it.
    stale_divergence: bool = False
    # Set on an 'unsat' answer reached by the divergence repair: the enforced
    # prefix constraints that each contradict the flipped target on their
    # own, as [{'ppt', 'guid', 'same_bytes', 'equivalent'}].  'same_bytes':
    # the pin reads only bytes the target reads; 'equivalent': the pin is
    # the target's own test (pin <=> target's original direction), i.e. the
    # same check earlier on the path (json.h's size pass re-checked by its
    # parse pass) rather than a guard that merely conflicts on this path.
    # Evidence about this seed's path only -- another path may reach the
    # target without the pin -- so it is recorded, never promoted to dead.
    shadowed_by: Optional[list] = None


class RunTimedOut(Exception):
    """Raised when a mutated-seed program run exceeds the allowed time budget.

    This is expected to happen when a solver-generated input exercises a loop
    that the DFSan-instrumented program cannot exit in reasonable time.
    The caller should skip this target and move on.
    """
    pass


@dataclass
class FlipPositionFilter:
    """Restricts which constraint positions are attempted during a flip run.

    At most one of flip_at or (flip_after/flip_before) may be set.
    flip_at: attempt only the single constraint at this index.
    flip_after: skip all constraints at or before this index.
    flip_before: skip all constraints at or after this index.
    """
    flip_at: Optional[int] = None
    flip_after: Optional[int] = None
    flip_before: Optional[int] = None


@dataclass
class ParallelismConfig:
    """Parallelism knobs for a branch-flipper run."""
    calcs_parallelism: int = 2
    flip_parallelism: int = 1
    switch_parallelism: int = 1
    parallel_passes: bool = False
