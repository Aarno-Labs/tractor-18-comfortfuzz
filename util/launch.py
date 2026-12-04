"""Starting other programs, in one place.

    run(cmd, cwd=...)     wait for it; -> Done(rc, timed_out, secs, out, err)
    start(cmd, cwd=...)   -> Popen, for a caller that polls
    stop(p)               kill what start() started, with its descendants

Every launch takes an argument list (never a shell string) and a working
directory, and gets a copy of the environment given.  The child leads its own
process group, so a timeout or stop() kills it with everything it started.  It
is sent SIGTERM when this process dies, and this process kills the groups it
still has running when it exits or is sent SIGTERM; a chain of scripts that all
start their children here therefore comes down together.  Each launch is one
line in $COMFORT_FUZZ_LOGS/launch.log.
"""
import atexit, collections, ctypes, os, shlex, signal, subprocess, sys, threading, time

Done = collections.namedtuple('Done', 'rc timed_out secs out err')
_live, _owner = {}, None
_libc = ctypes.CDLL(None, use_errno=True)
PR_SET_PDEATHSIG = 1


def _in_child():
    _libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM)


def _cleanup():
    if os.getpid() != _owner: return   # a forked copy of this process owns no children
    for pid, p in list(_live.items()):
        if p.poll() is not None: continue
        try: os.killpg(pid, signal.SIGKILL)
        except OSError: pass


def _on_term(signum, frame):
    sys.exit(128 + signum)


def _arm():
    global _owner
    if _owner == os.getpid(): return
    _owner = os.getpid(); _live.clear(); atexit.register(_cleanup)
    if threading.current_thread() is threading.main_thread() and signal.getsignal(signal.SIGTERM) is signal.SIG_DFL:
        signal.signal(signal.SIGTERM, _on_term)


def _log(pid, cwd, cmd, note):
    d = os.environ.get('COMFORT_FUZZ_LOGS')
    if not d: return
    try:
        os.makedirs(d, exist_ok=True)
        line = '%s pid=%d by=%d %s cwd=%s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S'), pid, os.getpid(), note, cwd, shlex.join(cmd))
        fd = os.open(os.path.join(d, 'launch.log'), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try: os.write(fd, line.encode(errors='replace'))
        finally: os.close(fd)
    except OSError: pass


def _popen(cmd, cwd, env, stdin, stdout, stderr, text):
    if isinstance(cmd, (str, bytes)): raise TypeError('launch: an argument list is needed, not a shell string')
    cmd = [os.fspath(c) for c in cmd]; _arm()
    # The parent-death signal follows the starting thread, so only the main thread asks for it.
    main = threading.current_thread() is threading.main_thread()
    p = subprocess.Popen(cmd, cwd=cwd, env=dict(os.environ if env is None else env), stdin=stdin, stdout=stdout, stderr=stderr,
                         text=text, errors='replace' if text else None, start_new_session=True, preexec_fn=_in_child if main else None)
    _live[p.pid] = p
    return p, cmd


def start(cmd, *, cwd, env=None, stdin=subprocess.DEVNULL, stdout=None, stderr=None):
    """Start cmd in its own process group; the caller polls it and calls stop() to end it early."""
    p, cmd = _popen(cmd, cwd, env, stdin, stdout, stderr, False)
    _log(p.pid, cwd, cmd, 'started')
    return p


def stop(p):
    """Kill p's whole process group and reap p."""
    try: os.killpg(p.pid, signal.SIGKILL)
    except OSError: pass
    p.wait(); _live.pop(p.pid, None)


def run(cmd, *, cwd, env=None, timeout=None, stdin=subprocess.DEVNULL, stdout=None, stderr=None, capture=False):
    """Run cmd to its end, or kill its group after timeout seconds (rc -9).  capture: out and err are its output, as text."""
    t0 = time.time()
    if capture: stdout, stderr = subprocess.PIPE, subprocess.PIPE
    p, cmd = _popen(cmd, cwd, env, stdin, stdout, stderr, capture)
    out, err, timed_out = None, None, False
    try:
        try: out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try: os.killpg(p.pid, signal.SIGKILL)
            except OSError: pass
            out, err = p.communicate()
    finally:
        if p.poll() is None: stop(p)
        _live.pop(p.pid, None)
    rc = -9 if timed_out else p.returncode
    secs = round(time.time() - t0, 1)
    _log(p.pid, cwd, cmd, 'rc=%d secs=%s%s' % (rc, secs, ' TIMEOUT' if timed_out else ''))
    return Done(rc, timed_out, secs, out, err)
