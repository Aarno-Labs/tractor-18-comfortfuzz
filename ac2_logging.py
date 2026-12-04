#!/usr/bin/env python
"""Our custom logging code

It logs to the screen and to a file inside of the logs/ folder. In there
you'll see a folder for the current day.

To get a log object anywhere simply do:
    import ac2_logging
    logger = ac2_logging.logger("useful_name")
"""

import os
import sys
import errno
import random
import re
from datetime import datetime

import logging
import logging.handlers

from typing import (
    Union, Any, List,
)
import util.types as ts


# Provide for customization via the `COMFORT_FUZZ_LOGS` environment variable.
LOGDIR = os.getenv("COMFORT_FUZZ_LOGS", default="logs")


class FilterUnwantedFunctions:
    def __init__(self) -> None:
        # Insert here the names of the functions that you want to avoid
        # logging. e.g.
        # fns_to_ignore = [r'unstage_instance',
        #                  r'firmadyne.py>*__exit__',
        #                 ]
        #
        # The matching is done by looking to see if the function is anywhere in
        # the stack trace. Any log messages from functions called by the
        # one added to fns_to_ignore will be filtered out too.
        #
        # The filtering only happens at the consol level, the original message will
        # still be logged to the log file.
        #
        # You can also do this at runtime by doing something like:
        # LogFilter.fns_to_ignore.append(r'boo')
        self.fns_to_ignore: List[str] = []


    def __call__(self, record: logging.LogRecord) -> bool:
        # ComfortLogAdapter adds this attribute when its `process` method
        # is called.
        # weirdo. Anywho, work around that.
        stack_trace = getattr(record, 'stack_trace', None)
        if stack_trace is None:
            return True

        bad_fns = [fn for fn in self.fns_to_ignore
                   if re.search(fn, stack_trace)]
        if bad_fns:
            return False
        return True


LogFilter = FilterUnwantedFunctions()
filter_unwanted_functions = LogFilter


class ComfortLogAdapter(logging.LoggerAdapter):
    """Allows filtering out messages coming from particular functions

    The filtering is done by looking at the whole stacktrace, which
    this LoggerAdapter adds as a new attribute that the filtering
    function can recover and look at.

    See FilterUnwantedFunctions for all the details.
    """
    def process(self, msg, kwargs):
        (_, _, _, stack) = self.logger.findCaller(stack_info=True)
        if not 'extra' in kwargs:
            kwargs['extra'] = {}

        kwargs['extra']['stack_trace'] = stack
        return msg, kwargs


def logger(name: str,
           loglevel: Union[int, str] = logging.DEBUG,
          ) -> ts.Logger:
    """Get a logger object

    If we already have one set up it is returned, otherwise a new one is
    created.

    loglevel can be an int like logging.DEBUG or a string like
    'DEBUG'. see logging.setLevel for how this works.

    If no log has been set up already, 'name' will be included in the
    filename for the log file. The log file will be named like:
    LOGDIR/todays_date/<timestamp>_name_<randomnumber>
    (see get_log_filename for the details).
    """
    # Get the root logger. If that has been configured
    # then there's nothing for us to do.
    # We don't want to do configuration using name. We only
    # want one log object per script instance, otherwise the
    # log will end up split up into multiple files. Name will
    # be used to name the log file
    root_logger = logging.getLogger()

    # Logging already set up, nothing to do
    if root_logger.handlers:
        return ComfortLogAdapter(logging.getLogger(name), {'name': name})

    log_filename = get_log_filename(name)
    setup_logging(root_logger, log_filename, loglevel)

    return ComfortLogAdapter(logging.getLogger(name), {'name': name})


def get_log_filename(logger_name: str) -> str:
    """Figures out the file where we should log messages

    Also sets up the folder where that file will be written to
    """
    ds = '%04d_%02d_%02d' % datetime.now().timetuple()[0:3]
    daydir = os.path.join(LOGDIR, ds)
    if not os.path.exists(daydir):
        try:
            os.makedirs(daydir)
        except OSError as e:
            # If multiple python scripts are running at the same time
            # (e.g. when running our tests in parallel) there's a
            # race condition here where two scripts see that the
            # folder doesn't exist, but only one gets to create it.
            if e.errno != errno.EEXIST:
                raise
        # Sometimes this code gets run as root (e.g. if you run e2e around
        # midnight), make sure non-root users can still do logging.
        os.chmod(daydir, 0o777)

    # This check is outside the if for full paranoia (someone created
    # and deleted the folder in the time it took us to check and
    # try to create it)
    if not os.path.isdir(daydir):
        raise Exception("Logging dir for today is not a folder: %s" % daydir)

    timestamp = '%04d_%02d_%02d_%02d%02d' % datetime.now().timetuple()[0:5]

    base_name = "%s_%s_%d" % (timestamp, logger_name, os.getpid())
    return os.path.join(daydir, base_name)


# From https://stackoverflow.com/a/35804945
def add_log_level(level_name: str,
                  level_num: int) -> None:
    """
    Comprehensively adds a new logging level to the `logging` module and the
    currently configured logging class.

    `level_name` becomes an attribute of the `logging` module with the value
    `level_num`. You will be able to use this new trace level by calling
    `logging.level_name.lower()`.

    To avoid accidental clobberings of existing attributes, this method will
    raise an `AttributeError` if the level name is already an attribute of the
    `logging` module or if the method name is already present

    Example
    -------
    >>> addLoggingLevel('TRACE', logging.DEBUG - 5)
    >>> logging.getLogger(__name__).setLevel("TRACE")
    >>> logging.getLogger(__name__).trace('that worked')
    >>> logging.trace('so did this')
    >>> logging.TRACE
    5

    """
    method_name = level_name.lower()

    if hasattr(logging, level_name):
       raise AttributeError('{} already defined in logging module'.format(level_name))
    if hasattr(logging, method_name):
       raise AttributeError('{} already defined in logging module'.format(method_name))
    if hasattr(logging.getLoggerClass(), method_name):
       raise AttributeError('{} already defined in logger class'.format(method_name))

    # This method was inspired by the answers to Stack Overflow post
    # http://stackoverflow.com/q/2183233/2988730, especially
    # http://stackoverflow.com/a/13638084/2988730
    def log_for_level(self, message, *args, **kwargs):
        if self.isEnabledFor(level_num):
            self._log(level_num, message, args, **kwargs)
    def log_to_root(message, *args, **kwargs):
        logging.log(level_num, message, *args, **kwargs)

    logging.addLevelName(level_num, level_name)
    setattr(logging, level_name, level_num)
    setattr(logging.getLoggerClass(), method_name, log_for_level)
    setattr(logging, method_name, log_to_root)

    # Also add the level to our adapter
    def log_for_level_in_adapter(self, message, *args, **kwargs):
        if self.logger.isEnabledFor(level_num):
            self.logger._log(level_num, message, args, **kwargs)

    setattr(ComfortLogAdapter, method_name, log_for_level_in_adapter)


def setup_logging(logger_obj: ts.Logger,
                  log_filename: str,
                  loglevel: Union[int, str],
                 ) -> None:
    """Sets up the logging handlers

    One for the console, one for file output. loglevel only applies
    to the console one. The file will always have all output.

    The file handler will output to log_filename.
    """
    # Add new TRACE level for scaffolding code that can become very
    # verbose
    add_log_level('TRACE', logging.DEBUG - 5)

    # loglevel only applies to the console handler. For the file handler
    # we always do TRACE. For that to work, we need to set the level
    # for the logger to be TRACE.
    # the type ignore is required, otherwise mypy gets mad becuase it
    # doesn't know we added the new TRACE attribute to logging.
    logger_obj.setLevel(logging.TRACE)  #type: ignore

    # stdout logger_obj, set to print at the passed level
    ch = logging.StreamHandler()
    ch.setLevel(loglevel)
    ch.addFilter(filter_unwanted_functions)

    # file logger_obj, set to print all msgs to file
    fh = logging.FileHandler(log_filename)
    fh.setLevel(logging.TRACE)  #type: ignore

    # Memory logging
    logging.handlers.MemoryHandler(1024*10, logging.ERROR, fh)

    # Set formatting. Add [pid:%(process)d|tid:%(thread)d] after the logger
    # name if you need to debug multi-threaded/multi-process programs.
    formatter = logging.Formatter("%(asctime)s %(levelname)s:%(name)s: "
                                  "%(message)s [%(module)s:%(lineno)d]",
                                  '%H:%M:%S')

    # Add formatter to ch and fh
    ch.setFormatter(formatter)
    fh.setFormatter(formatter)

    # Add ch and fh to logger_obj
    logger_obj.addHandler(ch)
    logger_obj.addHandler(fh)

    # Note: setting to DEBUG may help in troubleshooting SSH issues.
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("invoke").setLevel(logging.WARNING)
    logging.getLogger("fabric").setLevel(logging.WARNING)
    logging.getLogger("kombu").setLevel(logging.WARNING)


def doing_debug() -> bool:
    """Returns True if the console handler for the root logger is set for debug output

    Our loggers are always set up to DEBUG level so that the file handler can
    be set up for DEBUG level too, but for some scenarios it's useful to know
    if the console handler is set up for DEBUG to decide how much to
    generate of other kinds of non-logging output (e.g. build output).

    This is kind of a hack and completely dependent on how we set up our logging
    in setup_logging. So if that changes, this will have to change.
    """
    root_logger = logging.getLogger()
    for h in root_logger.handlers:
        if not isinstance(h, logging.StreamHandler):
            continue
        return h.level <= logging.DEBUG

    raise Exception("No stream handler configured for this logger: %s" %
                    root_logger.handlers)


def test_filtering() -> None:
    """Tests that filtering out specific functions works

    Instead of the
    > 'You won't see this'
    message you should see nothing. But if you look at the generated
    log file (under logs/<date>/) you should see the message.
    """
    def filter_me_plz() -> None:
        _l = logger("logger_filter_test", loglevel='INFO')
        # This shouldn't show up on the console
        _l.info("You won't see this")

    LogFilter.fns_to_ignore.append(r'filter_me_plz')
    filter_me_plz()


if __name__ == "__main__":
    # Simple test of our logging code. This also enables mypy to
    # see all the code if you check this file by itself.
    _l = logger("logger_test", loglevel='INFO')
    _l.error("Testing! (error)")
    # Debug and info messages should only show up in the file
    _l.info("You should see this (info)")
    _l.debug("You shouldn't see this (debug)")
    _l.trace("You really shouldn't see this (trace)")

    if doing_debug():
        _l.error("This logger shouldn't be doing DEBUG :(")

    test_filtering()
