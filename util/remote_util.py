#!/usr/bin/env python
"""Utilities for running commands remotely"""

from enum import Enum
import os
from threading import Thread

from typing import (
    Optional, List, MutableMapping, Generic, Union, Any, TYPE_CHECKING,
)

from fabric import (
    Connection,
    Result,
)

import ac2_logging

import util.generics as gs
from util.runner_util import execute_command_str
from util.utils import decode

if TYPE_CHECKING:
    from comfortutils.testapp import AppInstance


HostOrConn = Union[str, Connection]


class TunnelDirection(Enum):
    Local = 1
    Remote = 2


class TunnelException(Exception):
    """Raised when creating an ssh tunnel fails

    The exception field has the original exception
    """
    def __init__(self, exc: Exception) -> None:
        Exception.__init__(self, "Tunnel Exception")
        self.exception = exc


class RemoteInfo(Generic[gs.Gen_AppInfoForAnalysisTy]):
    def __init__(self,
                 app_info, #type: gs.Gen_AppInfoForAnalysisTy
                 host, #type: str
                 folder #type: str
                ):
        #type: (...) -> None
        self.app_info = app_info #type: gs.Gen_AppInfoForAnalysisTy
        self.host = host
        self.folder = folder


def open_connection(host):
    #type: (str) -> Connection
    """Opens a connection the remote host

    We set inline_ssh_env guarantees that the environment will be set.
    Otherwise we depend on the ssh config letting environemnt variables
    through (which appears to not be the default).
    """
    # Paramiko connection configuration
    # https://docs.paramiko.org/en/latest/api/client.html
    the_timeout = 100
    connect_kwargs = {
        "timeout": the_timeout,  # timeout (in seconds) for the TCP connect
        "auth_timeout": the_timeout,  # timeout (in seconds) to wait for an authentication response
        "banner_timeout": the_timeout,  # timeout (in seconds) to wait for the SSH banner to be presented
    }
    return Connection(host,
                      inline_ssh_env=True,
                      connect_kwargs=connect_kwargs)


class GetConnection:
    def __init__(self, host_or_conn: HostOrConn) -> None:
        self._host_or_conn = host_or_conn
        self._conn: Optional[Connection] = None
        # If we are the ones to open the connection this will be
        # True so we close
        self._close_conn = False


    def __enter__(self) -> Connection:
        if self._conn is not None:
            raise RuntimeError("GetConnection context manager called twice")

        if isinstance(self._host_or_conn, Connection):
            self._conn = self._host_or_conn
            return self._conn

        self._conn = open_connection(self._host_or_conn)
        self._close_conn = True
        return self._conn


    def __exit__(self,
                 exc_type: Any,
                 exc_value: Any,
                 traceback: Any
                ) -> None:
        if self._conn is None:
            return

        if not self._close_conn:
            self._conn = None
            return

        self._conn.close()
        self._conn = None
        self._close_conn = False



def run_remote_command(host_or_conn,            #type: HostOrConn
                       cmd,                     #type: str
                       env=None,                #type: Optional[MutableMapping[str, str]]
                       run_from=None,           #type: Optional[str]
                       fail_ok=False,           #type: bool
                       quiet=False,             #type: bool
                      ):
    #type: (...) -> Result
    """Runs the passed command using the passed ssh connection

    env should only contain variables to update in the environment
    in the target machine. Don't pass os.environ since that may cause
    malfunction if the local configuration is not exactly the same
    as the remote one (e.g. different usernames).

    If run_from is not None it should be a string pointing to a folder
    *on the remote machine*.

    Returns a fabric.Result object. If fail_ok is True
    we won't log a failure in running the command. Currently
    a failure is defined by fabric, which normally means
    non-zero exit status.

    Note that if an error at the connection level happens (e.g. we
    can't resolve the hostname for the connection, or we can't connect
    to it) an exception will be raised. Also note that you won't
    see that exception happen when you call open_connection because
    Connections are lazy objects.

    If quiet is True, this function will try to be as quiet as possible
    in the log.
    """
    logger = ac2_logging.logger("remote_util")

    with GetConnection(host_or_conn) as conn:
        if not quiet:
            logger.trace("Running command on host %s: %s", conn.host, cmd)
            logger.trace("env: %s", env)

        # Without warn=True we would get an exception if the command
        # exits with non-zero
        # hide=True means don't print stdout/stderr to the screen.
        if run_from:
            with conn.cd(run_from):
                result = conn.run(cmd, env=env, warn=True, hide=True)
        else:
            result = conn.run(cmd, env=env, warn=True, hide=True)

        if not fail_ok and not result.ok:
            logger.error("Failed to run command on host %s: %s\n"
                         "Exit code: %d\n"
                         "stdout: \n%s\n"
                         "stderr: \n%s\n",
                         conn.host,
                         cmd,
                         result.exited,
                         decode(result.stdout),
                         decode(result.stderr))
        else:
            if not quiet:
                if result.stdout.strip():
                    logger.trace("stdout:\n%s", decode(result.stdout))
                if result.stderr.strip():
                    logger.trace("stderr:\n%s", decode(result.stderr))

        return result


def get_remote_command_output(host_or_conn, command):
    #type: (HostOrConn, List[str]) -> Optional[bytes]
    """Runs '<command>' on the passed host and returns the output

    If the command fails None is returned
    """
    logger = ac2_logging.logger("remote_util")

    try:
        result = run_remote_command(host_or_conn, " ".join(command))
    except Exception:
        logger.exception("Couldn't run command %s on host %s",
                         command, host_or_conn)
        return None

    if not result.ok:
        logger.error("Couldn't run command %s on host %s: %s",
                     command, host_or_conn, result.stderr)
        return None

    return result.stdout.encode()


class RunRemoteServer(Thread):
    """Runs a server remotely

    We do this on a thread because fabric blocks until the command
    finishes. You'll have to stop the server through some other means
    so that we can finish.

    Note that doing RunRemoteServer.conn.close() will stop the thread
    but will leave the server running on the remote machine.
    """
    def __init__(self,
                 host: str,
                 cmd: str,
                 env: Optional[MutableMapping[str, str]] = None,
                 run_from: Optional[str] = None,
                 fail_ok: bool = False,
                 quiet: bool = False
                ) -> None:
        super(RunRemoteServer, self).__init__()

        self.conn = open_connection(host)
        self.cmd = cmd
        self.env = env
        self.run_from = run_from
        self.fail_ok = fail_ok
        self.quiet = quiet
        self.result = None      #type: Optional[Result]


    def run(self):
        #type: () -> None
        self.result = run_remote_command(self.conn, self.cmd, env=self.env,
                                         run_from=self.run_from,
                                         fail_ok=self.fail_ok,
                                         quiet=self.quiet)


def send_file(host_or_conn, filename, dest=None):
    #type: (HostOrConn, str, Optional[str]) -> bool
    """Sends the passed file to the remote host

    If dest is not None, it represents the name of the destination
    file. Otherwise filename will be used.
    """
    logger = ac2_logging.logger("remote_util")

    if dest:
        logger.trace("Copying file %s to %s:%s", filename, host_or_conn, dest)
    else:
        logger.trace("Copying file %s to %s", filename, host_or_conn)
        # We need to explicitly set remote filename otherwise
        # our path it's taken to mean relative to $HOME
        dest = filename

    with GetConnection(host_or_conn) as conn:
        try:
            conn.put(filename, remote=dest)
        except Exception:
            logger.exception("Couldn't send file %s to %s:%s", filename,
                             host_or_conn, dest)
            return False

        return True


def get_file(host_or_conn: HostOrConn,
             remote: str,
             local: str,
            ) -> bool:
    """Brings the passed file from the remote host"""
    logger = ac2_logging.logger("remote_util")

    logger.trace("Bringing remote file %s:%s to %s", host_or_conn, remote, local)

    with GetConnection(host_or_conn) as conn:
        try:
            conn.get(remote, local=local)
        except Exception:
            logger.exception("Couldn't get file %s:%s from %s", host_or_conn, remote,
                             local)
            return False

        return True


def get_folder(host, folder, dest=None, as_root=False):
    #type: (str, str, Optional[str], bool) -> bool
    """Gets the passed folder from the remote host

    If dest is not None, it represents the name of the destination
    folder locally. Otherwise folder will be used.

    if as_root is True, we will use sudo in the destination machine to
    do the copy. Note that this requires that you have passwordless
    sudo there.
    """
    logger = ac2_logging.logger("remote_util")

    if dest:
        logger.trace("Copying folder %s:%s to %s", host, folder, dest)
    else:
        logger.trace("Copying folder %s from %s", folder, host)
        # We need to explicitly set remote filename otherwise
        # our path it's taken to mean relative to $HOME
        dest = folder

    # XXX: Do we need to make sure the local folder exists?
    rsync_cmd = ["rsync", "-axz", "--delete"]
    if as_root:
        rsync_cmd.append('''--rsync-path=\"sudo rsync\"''')

    # The /s at the end of the folders are crucial to avoid getting nested
    # folders
    rsync_cmd += ["%s:%s/" % (host, folder),
                  "%s/" % dest]

    logger.trace("Copying instance from remote machine using command:\n%s",
                 rsync_cmd)

    rsync_result = execute_command_str(rsync_cmd, shell=True, quiet=True)
    if rsync_result.ret != 0:
        logger.error("Couldn't copy folder from remote host %s: %d\n"
                     "Command was: %s\n"
                     "stdout: %s\n"
                     "stderr: %s", host,
                     rsync_result.ret,
                     rsync_cmd,
                     decode(rsync_result.stdout),
                     decode(rsync_result.stderr))
        return False

    logger.trace("Folder received")
    return True


def send_folder(host: str,
                folder: str,
                dest: Optional[str] = None,
                as_root: bool = False,
                exclude: Optional[str] = None,
               ) -> bool:
    """Sends the passed folder to the remote host

    If dest is not None, it represents the name of the destination
    folder. Otherwise folder will be used.

    if as_root is True, we will use sudo in the destination machine to
    do the copy. Note that this requires that you have passwordless
    sudo there.

    If exclude is not None, it will be passed to rsync's --exclude parameter.
    """
    logger = ac2_logging.logger("remote_util")

    if dest:
        logger.trace("Copying folder %s to %s:%s", folder, host, dest)
    else:
        logger.trace("Copying folder %s to %s", folder, host)
        # We need to explicitly set remote filename otherwise
        # our path it's taken to mean relative to $HOME
        dest = folder

    # We need to make sure the destination folder exists
    mkdir_cmd = "mkdir -p %s" % dest
    mkdir_result = run_remote_command(host, mkdir_cmd, quiet=True)
    if not mkdir_result.ok:
        logger.error("Couldn't create remote folder to send instance")
        return False

    rsync_cmd = ["rsync", "-axz", "--delete"]
    if as_root:
        rsync_cmd.append('''--rsync-path=\"sudo rsync\"''')

    if exclude:
        rsync_cmd.append(f"--exclude={exclude}")

    # The /s at the end of the folders are crucial to avoid getting nested
    # folders
    rsync_cmd += ["%s/" % folder,
                  "%s:%s/" % (host, dest)]

    logger.trace("Copying instance to remote machine using command:\n%s", rsync_cmd)

    rsync_result = execute_command_str(rsync_cmd, shell=True, quiet=True)
    if rsync_result.ret != 0:
        logger.error("Couldn't copy folder to remote host %s: %d\n"
                     "Command was: %s\n"
                     "stdout: %s\n"
                     "stderr: %s", host, rsync_result.ret,
                     rsync_cmd,
                     decode(rsync_result.stdout),
                     decode(rsync_result.stderr))
        return False

    logger.trace("Folder sent")
    return True


def delete_file(host_or_conn, filename):
    #type: (HostOrConn, str) -> bool
    """Tries to delete the passed file from the remote host.

    It's okay if the file doesn't exist.

    Returns True if all goes well
    """
    rm_cmd = "rm -f %s" % filename
    return run_remote_command(host_or_conn, rm_cmd, quiet=True).ok


def send_instance(host, inst, dest_folder):
    #type: (str, AppInstance, str) -> bool
    """Sends the passed AppInstance to the remote machine.

    - Makes sure the destination folder exists
    - rsyncs the instance there.

    Returns true if all went well.
    """
    logger = ac2_logging.logger("remote_util")

    logger.trace("Sending instance %s to %s:%s", inst.inst_dir, host, dest_folder)

    if not send_folder(host, inst.inst_dir, dest_folder):
        logger.error("Couldn't send instance %s to remote host %s",
                     inst.inst_dir, host)
        return False

    logger.trace("Instance sent")
    return True


def delete_folder(host_or_conn, folder):
    #type: (HostOrConn, str) -> bool
    """Tries to delete the passed folder from the remote host

    It's okay if the folder doesn't exist.

    Returns True if all goes well
    """
    # Paranoia
    if os.path.dirname(folder) == "/":
        raise ValueError("Refusing to delete system folder %s" % folder)

    rm_cmd = "rm -rf %s" % folder
    return run_remote_command(host_or_conn, rm_cmd, quiet=True).ok


class RemoteTempFile:
    """A context manager to create a unique temp filename in a remote machine

    When the context manager exits the file will be removed
    """
    def __init__(self,
                 host_or_conn: HostOrConn,
                ) -> None:
        self.host_or_conn = host_or_conn
        # Will be filled in in __enter__
        self._filename: Optional[str] = None


    @property
    def filename(self) -> str:
        if self._filename is None:
            raise RuntimeError("No filename available, are you outside the "
                               "context manager block?")

        return self._filename


    def __enter__(self) -> 'RemoteTempFile':
        res = run_remote_command(self.host_or_conn, "mktemp", quiet=True)
        if not res.ok:
            raise RuntimeError("Couldn't create remote temp file, sorry")

        if not res.stdout:
            raise RuntimeError("Didn't get any output from mktemp")

        self._filename = res.stdout.strip()
        return self


    def __exit__(self,
                 exc_type: Any,
                 exc_value: Any,
                 traceback: Any
                ) -> None:
        if not self._filename:
            return

        delete_file(self.host_or_conn, self._filename)
        self._filename = None
