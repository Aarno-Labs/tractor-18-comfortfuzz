import logging
import os
import subprocess

import pytest

import ac2_logging

# pytest sets up its own root logger handlers before our code runs, so
# ac2_logging.logger() sees non-empty handlers and skips setup_logging(),
# meaning add_log_level('TRACE', ...) is never called and
# ComfortLogAdapter.trace is never registered.  Do it explicitly here.
if not hasattr(logging, 'TRACE'):
    ac2_logging.add_log_level('TRACE', logging.DEBUG - 5)

from util.app_info.app_info_util import AppInfo
from util.app_info import app_info
from util.app_runner import setup_app_runner
from util.runner_util import get_runner
from util.sinks import MemtransferSink

from tests.test_util import get_test_app_home, get_testapps_dir
from tests.branch_flipper.helpers import run_flipper, get_reference_seeds

TESTAPPS_DIR = os.path.realpath(
    os.path.join(os.path.dirname(__file__), '..', '..', 'testapps')
)


def _ensure_built(app_name: str) -> None:
    """Build the test app (make is a no-op if already up to date)."""
    subprocess.check_call(
        ['make', f'build/{app_name}.built'],
        cwd=TESTAPPS_DIR,
    )


def make_test_app_fixture(app_name: str):
    """Return a session-scoped pytest fixture for the named test app.

    All test apps share the same AppInfo defaults.  Adding a new test app
    requires only a single call to this function in conftest.py.
    """
    @pytest.fixture(scope='session', name=f'{app_name}_app')
    def fixture():
        _ensure_built(app_name)
        os.environ['APP_HOME'] = get_test_app_home()

        seed_path = os.path.join(
            get_testapps_dir(), 'branch_flipper', app_name, 'seed.bin'
        )

        raw_info = AppInfo(
            app_name=app_name,
            exe_name=app_name,
            soft_timeout=5,
            hard_timeout=5,
            disable_critical_bytes=True,
        )

        setup_app_runner(raw_info)
        info = app_info.add_standard_analysis(raw_info, seed_path)
        runner = get_runner(info, sink_types=(MemtransferSink,))

        return info, runner, seed_path

    def test_fn(request):
        info, runner, seed_path = request.getfixturevalue(f'{app_name}_app')
        produced = run_flipper(info, runner, seed_path, info.get_local_analysis_folder())
        assert produced == get_reference_seeds(app_name)

    test_fn.__name__ = f'test_{app_name}'

    return fixture, test_fn


# ---------------------------------------------------------------------------
# Register fixtures for each test app here (one line per app).
# ---------------------------------------------------------------------------

# TODO: Disable switch_byte test for now. Need to review some optimizations
# that clang is doing at IR level. Also add empty reference to reference.
# switch_byte_app, test_switch_byte = make_test_app_fixture('switch_byte')

# TODO: Can't seem to replicate the get2() from libraw... It results in a 
# GlobalVariable. If we resolve that, does it trigger the perturbation that we
# want..? Unclear
# exif_offset_app, test_exif_offset = make_test_app_fixture('exif_offset')
