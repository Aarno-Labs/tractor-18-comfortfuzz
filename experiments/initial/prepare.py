#!/usr/bin/env python
"""A script to prepare an app for use by the different parts of comfortfuzz.

- For source-based apps, it builds them with instrumentation
- For binary-based apps (e.g. IoT devices), it sets up the fake default
instance.

We envision many other preparatory steps added here in the future
(e.g. making sure docker images for IoT devices are up to date, setting up qemu
snapshots for IoT devices, setting up docker images for oss-fuzz applications,
and so on).
"""
import os
import sys
import argparse

import ac2_logging

from util.app_info.app_info_util import (
    get_app_info,
    parse_app_info_args,
)
from util.app_runner import get_app_runner
import util.types as ts


def parse_args():
    #type: () -> argparse.Namespace
    """Parse command line args"""
    parser = argparse.ArgumentParser(
        description="Script to prepare an app for use by comfortfuzz")

    parser.add_argument('app',
                        help="Name of the app_info object for the target program. "
                             "There should be an <app>.py module in utils/app_info, that "
                             "we can import, with an <app> class defined inside. "
                             "Don't include the .py extension, e.g. cwebp_info")
    parser.add_argument("-L", "--loglevel", default="INFO",
                        # have argparse automatically convert the log-level to
                        # upper case
                        type=str.upper,
                        help="Set log level output. (e.g., --log-level DEBUG)")

    parser.add_argument('--app-args', type=parse_app_info_args, default={},
                        help="Extra arguments to the app_info constructor. Pass as "
                             "key=value separated by commas, e.g."
                             "--app-params=version=0.6.0'")
    parser.add_argument('-q', '--quiet', action='store_true',
                        help="Redirect stdout from the preparation process to /dev/null")
    parser.add_argument('-F', '--force', action='store_true',
                        help="Force preparing the app even if it's already all set up")

    return parser.parse_args()


def main(args: argparse.Namespace, logger: ts.Logger) -> int:
    """Prepares an app"""
    info = get_app_info(args.app, args.app_args, logger)

    app_runner = get_app_runner(info)

    if args.force:
        if not app_runner.nuke():
            logger.error("Couldn't nuke app")
            return 1

    app_runner.prepare()
    return 0


if __name__ == "__main__":
    cmd_line_args = parse_args()

    log_file_basename = "%s-%s" % (os.path.basename(sys.argv[0]), cmd_line_args.app)

    log = ac2_logging.logger(log_file_basename, loglevel=cmd_line_args.loglevel)
    log.debug("called as: %s", sys.argv)

    try:
        sys.exit(main(cmd_line_args, log))
    except Exception:
        log.exception("%s failed", sys.argv[0])
        sys.exit(1)
