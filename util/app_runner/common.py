#!/usr/bin/env python
"""Common code for all app runners"""

from contextlib import contextmanager
import ac2_logging
from threading import Thread
from typing import (
    Iterator, Tuple, IO, Optional
)

import subprocess

class PipeListener(Thread):
    """Listen to a specific pipe"""
    def __init__(self, pipe):
        #type: (Optional[IO[bytes]]) -> None
        super(PipeListener, self).__init__()
        self.pipe = pipe
        self.output = b""

    def run(self):
        #type: () -> None
        assert self.pipe is not None
        self.output = self.pipe.read()


class ProcListener(object):
    """Listen to a process through its lifetime.

    After the process is dead, call get_results to get its stdout
    and stderr. Specifically, this class should be used like so:
        proc = subprocess.Popen(...)
        listener = ProcListener(proc)
        <do stuff while proc runs until you want results>
        proc.terminate()
        proc.wait()
        out, err = listener.get_results()
    """

    def __init__(self, proc: 'subprocess.Popen[bytes]') -> None:
        self.proc = proc
        assert proc.stdout != proc.stderr, \
            "Not sure what would happen if this was the case, so " \
            "it's disallowed"
        self.outListener = PipeListener(proc.stdout)
        self.errListener = PipeListener(proc.stderr)
        self.outListener.start()
        self.errListener.start()

    def get_results(self) -> Tuple[bytes, bytes]:
        assert self.proc.poll() is not None, \
              "Should only be calling get_results on a dead process, or else " \
              "this will deadlock"

        self.outListener.join()
        self.errListener.join()
        return (self.outListener.output, self.errListener.output)


@contextmanager
def proc_lifetime(proc: subprocess.Popen) -> Iterator[None]:
    """Contextmanager that automatically closes proc when it exits"""
    logger = ac2_logging.logger(__name__)

    yield

    if proc.poll() is None:
        logger.debug("Stopping %s", proc.args)
        proc.terminate()
        proc.wait()
