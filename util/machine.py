"""How much of the machine a pipeline step may use.

COMFORT_FUZZ_CORES overrides the number of cores this process may run on.
"""
import os

CORES = int(os.environ.get('COMFORT_FUZZ_CORES') or len(os.sched_getaffinity(0)))


def jobs(most: int) -> int:
    """Parallel jobs for one step: at most *most*, and at most half the cores."""
    return max(1, min(most, CORES // 2))
