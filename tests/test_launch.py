"""util.launch: a timeout takes the whole process group, and each launch is logged."""
import os
import time

import pytest

from util import launch


def alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return open('/proc/%d/stat' % pid).read().split()[2] != 'Z'


def test_output_and_exit_code(tmp_path):
    d = launch.run(['sh', '-c', 'echo out; echo err >&2; exit 3'], cwd=str(tmp_path), capture=True)
    assert (d.rc, d.timed_out, d.out, d.err) == (3, False, 'out\n', 'err\n')


def test_timeout_kills_grandchildren(tmp_path):
    pidf = tmp_path / 'pid'
    d = launch.run(['sh', '-c', 'sleep 300 & echo $! > %s; wait' % pidf], cwd=str(tmp_path), timeout=1)
    assert d.timed_out and d.rc == -9
    time.sleep(0.2)
    assert not alive(int(pidf.read_text()))


def test_stop_kills_grandchildren(tmp_path):
    pidf = tmp_path / 'pid'
    p = launch.start(['sh', '-c', 'sleep 300 & echo $! > %s; wait' % pidf], cwd=str(tmp_path))
    while not pidf.exists() or not pidf.read_text().strip():
        time.sleep(0.05)
    launch.stop(p)
    time.sleep(0.2)
    assert not alive(int(pidf.read_text()))


def test_shell_string_is_refused(tmp_path):
    with pytest.raises(TypeError):
        launch.run('echo x', cwd=str(tmp_path))


def test_working_directory_and_environment(tmp_path):
    d = launch.run(['sh', '-c', 'pwd; echo $ONLY'], cwd=str(tmp_path), env={'PATH': os.environ['PATH'], 'ONLY': 'this'}, capture=True)
    assert d.out.split() == [os.path.realpath(str(tmp_path)), 'this']


def test_one_log_line_per_launch(tmp_path, monkeypatch):
    monkeypatch.setenv('COMFORT_FUZZ_LOGS', str(tmp_path / 'logs'))
    launch.run(['true'], cwd=str(tmp_path))
    launch.run(['false'], cwd=str(tmp_path))
    lines = (tmp_path / 'logs' / 'launch.log').read_text().splitlines()
    assert len(lines) == 2 and ' rc=0 ' in lines[0] and ' rc=1 ' in lines[1]
