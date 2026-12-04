"""Shared helpers for branch_flipper tests."""
import os
from typing import Optional

from experiments.branch_flipper.flipper_util.config import FlipPositionFilter, ParallelismConfig
from experiments.branch_flipper.branch_flipper import branches_flip_go
from tests.test_util import get_testapps_dir

import util.types as ts


def run_flipper(info: ts.AppInfoForAnalysisTy,
                runner: ts.RunnerTy,
                seed_path: str,
                analysis_dir: str,
                position_filter: FlipPositionFilter = None,
                max_rounds: Optional[int] = None,
                use_structured_mutator: bool = False,
                parallelism: ParallelismConfig = None,
                ) -> set:
    """Run branches_flip_go and return the set of produced seed contents.

    The original seed is excluded — only the newly generated corpus files
    are returned, as bytes objects.
    """
    branches_flip_go(
        info=info,
        seed_corpus=[seed_path],
        runner=runner,
        target=None,
        analysis_dir=analysis_dir,
        position_filter=position_filter,
        max_rounds=max_rounds,
        use_structured_mutator=use_structured_mutator,
        parallelism=parallelism,
    )

    corpus_dir = os.path.join(analysis_dir, 'flipper_corpus')
    original_name = os.path.basename(seed_path)

    produced = set()
    for fname in os.listdir(corpus_dir):
        if fname == original_name:
            continue
        with open(os.path.join(corpus_dir, fname), 'rb') as f:
            produced.add(f.read())
    return produced


def get_reference_seeds(app_name: str) -> set:
    """Return the set of expected seed contents for *app_name*.

    Reference seeds live in
    testapps/seeds/branch_flipper/<app_name>/reference/.
    Every file in that directory is treated as an expected corpus entry.
    """
    seed_dir = os.path.join(
        get_testapps_dir(), 'branch_flipper', app_name, 'reference'
    )
    seeds = set()
    for fname in os.listdir(seed_dir):
        with open(os.path.join(seed_dir, fname), 'rb') as f:
            seeds.add(f.read())
    return seeds
