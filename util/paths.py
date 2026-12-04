"""Where the toolchain, the app tree and the work area live.

Each default is the path inside the release image; set the environment
variable to run somewhere else.
"""
import os

# LLVM_HOME: install prefix of the DFSan toolchain (clang, dfsan_parse, llvm-cov).
LLVM_HOME = os.environ.get('LLVM_HOME', '/opt/llvm')
LLVM_BIN = os.path.join(LLVM_HOME, 'bin')
CLANG = os.path.join(LLVM_BIN, 'clang')
LLVM_COV = os.path.join(LLVM_BIN, 'llvm-cov')
LLVM_DIS = os.path.join(LLVM_BIN, 'llvm-dis')
LLVM_PROFDATA = os.path.join(LLVM_BIN, 'llvm-profdata')

# BENCHMARK_APPS_HOME: checkout of the benchmark apps repository.
BENCHMARK_APPS = os.environ.get('BENCHMARK_APPS_HOME', '/code/benchmark-apps')

# COMFORT_FUZZ_WORK: scratch area for per-app build copies and run output.
WORK_DIR = os.environ.get('COMFORT_FUZZ_WORK', '/code/work')
WORK_APP_HOME = os.path.join(WORK_DIR, 'hybrid', 'apps')
ARMS_ROOT = os.path.join(WORK_DIR, 'arms')

# TRACTOR_APP_DIR: the library directory of this run (set by appdir.py).
APP_DIR = os.environ.get('TRACTOR_APP_DIR')
GEN_DIR = os.path.join(APP_DIR, '.brcov') if APP_DIR else None


def run_cwd() -> str:
    """A writable working directory for child processes."""
    d = os.path.join(WORK_DIR, 'cwd')
    os.makedirs(d, exist_ok=True)
    return d
