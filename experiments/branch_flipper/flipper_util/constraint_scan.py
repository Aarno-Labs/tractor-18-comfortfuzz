import concurrent.futures
import json
import os
from typing import List, Optional, Sequence, cast

from util.dfsan import SwitchConstraint
from util.comfort_json import open_maybe_gzip
from util.sinks import Constraint

from experiments.branch_flipper.flipper_util.config import RunTimedOut

import util.types as ts


def _run_calcs_pass_with_timeout(mutated_file: str,
                                  runner: ts.RunnerTy,
                                  run_timeout: int,
                                  extra_options: Optional[List[str]] = None,
                                 ) -> str:
    """Run runner.calcs_pass with a wall-clock ceiling.

    run_timeout is taken directly from info.hard_timeout (set on the AppInfo
    object).  The runner's soft_timeout will kill the subprocess before this
    fires; hard_timeout is the outer safety net for the program run itself.

    Returns the calcs file path.  Raises RunTimedOut if the program run does
    not complete in time, or RuntimeError if the calcs pass fails.
    """
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(
        lambda: runner.calcs_pass(save_params=False, seed_file=mutated_file,
                                  extra_options=extra_options))
    try:
        result = future.result(timeout=run_timeout)
        executor.shutdown(wait=False)
        if not result:
            bounded = getattr(runner, 'bounded_seeds', None)
            key = os.path.abspath(mutated_file)
            if bounded is not None and key in bounded:
                bounded.discard(key)
                raise RunTimedOut("trace or parse hit a resource bound for %s"
                                  % mutated_file)
            raise RuntimeError("calcs_pass returned no file for %s" % mutated_file)
        return result
    except concurrent.futures.TimeoutError:
        executor.shutdown(wait=False)
        raise RunTimedOut(
            "calcs_pass did not finish within %d seconds" % run_timeout)


class _Directions(dict):
    """{guid: first-occurrence direction}, plus every occurrence in `.all`.

    A loop condition shares one guid across iterations; the k-th occurrence
    tests different bytes, so divergence must compare occurrence by occurrence.
    """
    def __init__(self) -> None:
        super().__init__()
        self.all: dict = {}
        # Direction-only records ("direction" type: the runtime logged the
        # branch although its condition carried no label, because the run was
        # asked for that id).  {guid: [direction, ...]} in execution order.
        self.untainted: dict = {}

    def at(self, guid, occurrence: int):
        """Direction of the occurrence-th record of guid, or None if not reached."""
        seq = self.all.get(guid)
        if seq is None or occurrence >= len(seq):
            return None
        return seq[occurrence]


def _scan_constraint_directions(calcs_file: str) -> dict:
    """Lightweight extraction of {guid: direction} from a calcs file.

    direction is the runtime value needed for the flip check:
      - bool      for branch constraints (runtime_value)
      - int|None  for switch constraints (case tag: value if in cases, else None for default)

    No Z3 expression parsing — reads only id, type, and runtime direction fields
    from the 'extra' section of the calcs file.
    Only the first occurrence of each guid is recorded (matches _find_first_diverging
    semantics which also only examines the first occurrence).
    """
    with open_maybe_gzip(calcs_file) as f:
        calcs = json.load(f)

    directions = _Directions()

    def _process(raw: dict) -> None:
        guid = raw.get('id')
        if guid is None:
            return
        ctype = raw.get('type')
        if ctype == 'bool':
            d = raw['result']
        elif ctype == 'switch':
            value = raw['value']
            cases = raw.get('cases', [])
            d = value if value in cases else None
        elif ctype == 'direction':
            directions.untainted.setdefault(guid, []).append(raw['result'])
            return
        else:
            raise ValueError("Unexpected constraint type %r for guid %s" % (ctype, guid))
        directions.all.setdefault(guid, []).append(d)
        directions.setdefault(guid, d)

    for raw in calcs.get('extra', []):
        _process(raw)

    return directions


def _target_was_flipped_quick(target: Constraint, directions: dict,
                              occurrence: int = 0) -> bool:
    """Return True if target took the opposite direction in the new run.

    Uses the lightweight directions dict from _scan_constraint_directions
    instead of fully parsed Constraint objects.  *occurrence* selects which
    dynamic record of the target's guid is meant (loop iterations share a guid).
    """
    observed = (directions.at(target.guid, occurrence)
                if isinstance(directions, _Directions) else directions.get(target.guid))
    if observed is None:
        return False
    return observed != target.runtime_boolean_value()


def _target_flipped_untainted(target: Constraint, directions) -> bool:
    """Did the target take the other direction with an untainted condition?

    A compare that succeeds returns a constant, so the branch on it leaves
    the trace and the occurrence check cannot see the flip.  The rerun is
    asked (DFSAN_OPTIONS log_branch_ids) to log the target's direction
    anyway; a direction-only record in the wanted direction is the flip.
    """
    recs = getattr(directions, 'untainted', {}).get(target.guid)
    if not recs:
        return False
    wanted = not target.runtime_boolean_value()
    return any(r == wanted for r in recs)


def _find_first_diverging_quick(path_constraints: Sequence[Constraint],
                                directions: dict,
                               ) -> Optional[Constraint]:
    """Return the first constraint in path_constraints that diverged in the new run.

    Uses the lightweight directions dict from _scan_constraint_directions.
    Returns the original Constraint object from path_constraints (which already
    has its Z3 expr, so it can be passed directly to the solver in recursion).
    """
    seen: dict = {}
    for c in path_constraints:
        k = seen.get(c.guid, 0)
        seen[c.guid] = k + 1
        if isinstance(directions, _Directions):
            reached = k < len(directions.all.get(c.guid, ()))
            observed = directions.at(c.guid, k)
        else:
            observed = directions.get(c.guid)
            reached = c.guid in directions
        if not reached:
            return c  # not reached in new run
        if isinstance(c, SwitchConstraint):
            if observed != _switch_case_tag(c):
                return c
        else:
            if observed != c.runtime_boolean_value():
                return c
    return None


def _target_was_flipped(target: Constraint,
                        new_constraints: List[Constraint]) -> bool:
    """Return True if target took the opposite direction in the new run"""
    original_value = target.runtime_boolean_value()
    for c in new_constraints:
        if c.guid == target.guid:
            return c.runtime_boolean_value() != original_value
    return False  # target not reached in new run


def _switch_case_tag(sc: SwitchConstraint) -> Optional[int]:
    """Return the case tag: the case value if sc took an explicit case, None for default."""
    return sc.value if sc.value in sc.cases else None


def _find_first_diverging(path_constraints: Sequence[Constraint],
                          new_constraints: List[Constraint]
                         ) -> Optional[Constraint]:
    """Return the first constraint in path_constraints that diverged in the new run.

    Walks path_constraints in execution order. Returns the first one
    that either wasn't reached in the new run or took a different direction.
    For SwitchConstraints, "direction" means the case tag (case value or default).
    """
    new_by_guid: dict = {}
    for c in new_constraints:
        new_by_guid.setdefault(c.guid, []).append(c)

    for c in path_constraints:
        if isinstance(c, SwitchConstraint):
            new_list = new_by_guid.get(c.guid, [])
            if not new_list:
                return c
            if _switch_case_tag(cast(SwitchConstraint, new_list[0])) != _switch_case_tag(c):
                return c
        else:
            if c.guid not in new_by_guid:
                return c
            if new_by_guid[c.guid][0].runtime_boolean_value() != c.runtime_boolean_value():
                return c

    return None
