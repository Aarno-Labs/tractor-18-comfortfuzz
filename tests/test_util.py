"""Utilities for all tests"""
import os
import time
from collections import OrderedDict
from datetime import timedelta
from multiprocessing import (
    Pool,
    cpu_count,
)

from typing import (
    TypeVar, Dict, Callable, NamedTuple, Tuple,
    List, Optional
)

import ac2_logging

from util.utils import get_app_home

TestResult = NamedTuple('TestResult',
                        [('target', str),
                         ('worked', bool),
                         # If the test failed, reason why. Can be multi-line
                         # (embed '\n' in it)
                         ('fail_reason', str)])

ArgsTy = TypeVar('ArgsTy')
def do_run_regressions(test_name: str,
                       tests_to_run: Dict[str, ArgsTy],
                       run_test: Callable[[Tuple[str, ArgsTy]], TestResult],
                       parallel: bool = True) \
                       -> Tuple[List[TestResult], List[TestResult]]:
    logger = ac2_logging.logger("regression")

    start = time.time()
    logger.info("=======================================")
    logger.info(f"Running {test_name} Regression Tests" )
    logger.info("=======================================")

    logger.debug("Have %d targets to test", len(tests_to_run))

    if parallel:
        # If don't have enough tests to fill all the CPUs then don't
        # overspawn children
        count = cpu_count() if cpu_count() <= len(tests_to_run) else len(tests_to_run)
        pool = Pool(processes=count)
        results = pool.map(run_test, tests_to_run.items())
    else:
        results = list(map(run_test, tests_to_run.items()))

    good_tests = []
    bad_tests = []

    for result in results:
        if result.worked:
            good_tests.append(result)
        else:
            bad_tests.append(result)

    if bad_tests:
        logger.error("==================================================")
        logger.error("Regression tests failed for the following targets:")
        logger.error("==================================================")
        for bad_test in bad_tests:
            logger.error("%s:\n%s\n", os.path.basename(bad_test.target),
                         bad_test.fail_reason)

        if good_tests:
            logger.info("Regression tests passed for the following targets:\n%s\n",
                        "\n".join(os.path.basename(g.target) for g in good_tests))
    else:
        logger.info("=========================================================")
        logger.info(f"{test_name} regression test passed.")
        logger.info("=========================================================")

    end = time.time()
    delta = timedelta(seconds=(end - start))
    logger.debug("Took %s to run", delta)
    return (bad_tests, good_tests)

def get_test_app_home() -> str:
    """Returns testapps/build/ relative to the comfortfuzz repo root.

    Set APP_HOME to this path when running branch_flipper tests so that
    BuildableTestApp can find the test binaries without needing benchmark-apps.
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.realpath(os.path.join(repo_root, 'testapps', 'build'))


def get_testapps_dir() -> str:
    """Returns testapps/ relative to the comfortfuzz repo root."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.realpath(os.path.join(repo_root, 'testapps'))


def get_test_binaries_dir():
    #type: () -> str
    """Returns the location of the precompiled binaries we use for testing"""
    app_home = get_app_home()
    return os.path.realpath(os.path.join(app_home,
                                         os.path.pardir,
                                         os.path.pardir,
                                         'test-data',
                                         'targets'))
