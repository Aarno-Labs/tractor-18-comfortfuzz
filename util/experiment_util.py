"""Util functions for all experiments"""

import os
from typing import (
    List, Optional, Iterator,
)
from contextlib import contextmanager
from tempfile import mkdtemp

import ac2_logging

from util.sink_funcs import ParsedPP
from util.sinks import (
    Constraint,
    Sink
)
from util.app_info.app_info_util import is_app_or_server_info
from util.runner_util import delete_folder

from util.comfort_json import (
    load as json_load,
    dump as json_dump,
)
import util.types as ts
from util.metadata import Metadata


def _get_file_for_experiment(info: ts.AppInfoForAnalysisTy,
                             experiment: str,
                             no_bug: bool = False,
                            ) -> str:
    """Helper for get_local_file_for_experiment and get_runtime_file_for_experiment

    If no_bug is True, it returns the file to use when the experiment
    didn't succeed
    """
    # XXX: Is it okay to drop the .txt extension that we had before? It's
    # always bothered me, and it's just a relic from the dinosaur age of
    # comfortfuzz :-)
    if no_bug:
        return f"{info.analysis_file_prefix}.{experiment}.nobugs.json"
    else:
        return f"{info.analysis_file_prefix}.{experiment}.json"


def get_local_file_for_experiment(info: ts.AppInfoForAnalysisTy,
                                  experiment: str,
                                  no_bug: bool = False,
                                 ) -> str:
    """Get the local filename for the passed experiment

    If no_bug is True, it returns the file to use when the experiment
    didn't succeed
    """
    return os.path.join(info.get_local_analysis_folder(),
                        _get_file_for_experiment(info, experiment, no_bug))


def get_runtime_file_for_experiment(info: ts.AppInfoForAnalysisTy,
                                    experiment: str,
                                    no_bug: bool = False,
                                   ) -> str:
    """Get the runtime filename for the passed experiment

    If no_bug is True, it returns the file to use when the experiment
    didn't succeed
    """
    return os.path.join(info.get_runtime_analysis_folder(),
                        _get_file_for_experiment(info, experiment, no_bug))


def get_calcs_file_path(info: ts.AppInfoForAnalysisTy,
                        local: bool = True,
                       ) -> str:
    """Returns the path to the calcs file for the passed AppInfo.

    If local is True, the path to the calcs file locally is returned.
    Otherwise, the path to the calcs file at runtime is returned, if such a
    distinction exists for this AppInfo.

    This doesn't check if the calcs file is actually there, it only
    returns the path where the calcs file *should* be
    """
    base_path = f"{info.analysis_file_prefix}.calcs"
    # The seed may live in a subdirectory of the analysis folder (e.g.
    # "poller/msg1.bin").  Derive the subdirectory from the resolved
    # seed_file so the calcs lookup matches where the file was saved.
    local_analysis = info.get_local_analysis_folder()
    seed_dir = os.path.dirname(info.seed_file)
    sub = os.path.relpath(seed_dir, local_analysis)

    if local:
        folder = local_analysis
    else:
        folder = info.get_runtime_analysis_folder()
    return os.path.join(folder, sub, base_path)


def get_critical_bytes_file_path(info: ts.AppInfoForAnalysisTy,
                                 local: bool = True,
                                ) -> str:
    """Returns the path to the critical bytes file for the passed AppInfo.

    If local is True, the path to the critical bytes file locally is returned.
    Otherwise, the path to the critical bytes file at runtime is returned, if such a
    distinction exists for this AppInfo.

    This doesn't check if the critical bytes file is actually there, it only
    returns the path where the critical bytes file *should* be
    """
    base_path = f"{info.analysis_file_prefix}.cbs"
    folder = info.get_local_analysis_folder() if local else info.get_runtime_analysis_folder()
    return os.path.join(folder, base_path)


def get_no_bugs_info(info: ts.AppInfoForAnalysisTy,
                     logger: ts.Logger,
                     experiment: str ='diode',
                    ) -> Optional[ts.NoBugsInfo]:
    """Tries to read an experiment's no bugs json file

    No bugs file is the file written to by an experiment (diode, buffer_overflow)
    when it's unable to find a bug.

    It contains information about the ppts for which it found no input and
    the branches protecting it.

    If experiment is not None, it should be a string that will
    replace 'diode' in the no bugs filename, eg. 'overflow'

    Returns None if the file doesn't exist or cannot be read or it has no info.
    """
    no_bugs_file = get_local_file_for_experiment(info, experiment, no_bug=True)
    logger.debug("Using %s no bugs file %s", experiment, no_bugs_file)

    if not os.path.exists(no_bugs_file):
        logger.warn("No 'no bugs' file %s found", no_bugs_file)
        return None

    logger.debug("'no bugs' file %s exists, reading it", no_bugs_file)

    try:
        with open(no_bugs_file, 'r') as f:
            no_bugs_info: ts.NoBugsInfo = json_load(f)["nobugs"]
    except Exception as e:
        logger.critical("Couldn't read no bugs file %s: %s",
                        no_bugs_file, e)
        return None

    if not no_bugs_info:
        logger.error("No info found in no bugs file %s", no_bugs_file)
        return None

    return no_bugs_info


def save_no_bug_info(filename: str,
                     no_bugs: List[ts.PptNoBugInfo],
                     logger: ts.Logger,
                    ) -> None:
    """Saves the passed no bug information to the overflow no bug json file

    - filename is the json file where to save the data.
    - no_bugs is a list of ts.PptNoBugInfo dicts with the following fields:
        - ppt is the program point where we couldn't find a bug
        - bug_constraints is the list of constraints we had at the point we realized
          there wasn't a bug
        - reason is a string explaining why we couldn't find a bug.

    The no bug info is stored as a dict where the keys are the
    base location for the sink (e.g. 'jpc_dec.c@500') and the
    values are a list of 'no bugs' that have been found at that
    base location. Most of the time that list should only have one
    element.

    If the no bug file already exists it adds the info to it, unless
    the same exact bug info is already in there.
    """
    logger.debug("Saving no bug info to file %s", filename)

    if os.path.exists(filename):
        with open(filename, 'r') as json_file:
            full_json = json_load(json_file)
    else:
        full_json = {"nobugs": {},
                     "index_of_metadata": Metadata.get_all_indexof_metadata(),
                     "string_metadata": Metadata.get_all_string_metadata()}

    existing = full_json["nobugs"]

    for no_bug_data in no_bugs:
        ppt = no_bug_data['ppt']
        try:
            pp = ParsedPP(ppt.get_base_loc())
        except ValueError:
            logger.warning("Failed to parse ppt %s. This is probably a binary. "
                           "Not saving nobugs", ppt)
            continue

        pp_id = pp.base_loc()

        if pp_id in existing:
            known = False
            # make sure it's not already in the list before adding it
            for no_bug_existing in existing[pp_id]:
                if no_bug_data == no_bug_existing:
                    logger.debug("'No Bug' for pp %s is already known, not adding again",
                                 pp_id)
                    known = True
                    break

            if not known:
                existing[pp_id].append(no_bug_data)
        else:
            existing[pp_id] = [no_bug_data]

    with open(filename, 'w') as json_file:
        json_dump(full_json, json_file)

    logger.debug("Wrote 'no bug' info to file %s", filename)


def grow_file(filename, desired_sz, info):
    #type: (str, int, ts.AppOrServerInfoTy) -> None
    """Grow a file to be desired_sz bytes long

    A giant hack while we get a proper mutator that can enlarge
    specific fields instead of just appending data at the end.
    """
    logger = ac2_logging.logger("experiment_util")

    # For the moment only devices take string inputs
    # and those use the string file mutator to do this work.
    # And OSS-Fuzz does not take them at all.
    if not is_app_or_server_info(info):
        raise NotImplementedError("Don't know how to grow files for "
                                  "info object of type %s" % type(info))

    file_sz = os.path.getsize(filename)
    if file_sz >= desired_sz:
        return

    logger.debug("Enlarging file from %d by adding %d bytes",
                 file_sz, desired_sz - file_sz)

    fill_char = info.seed_file_filler
    if len(fill_char) != 1:
        raise ValueError("Fill character argument should be a single character, "
                         "got %d instead" % len(fill_char))

    with open(filename, 'a') as f:
        f.write(fill_char * (desired_sz - file_sz))

    final_sz = os.path.getsize(filename)
    if final_sz != desired_sz:
        raise Exception("Seed file doesn't have the expected size: %d vs %d" %
                        (final_sz, desired_sz))

    logger.debug("Grew file %s to be %d bytes long", filename, final_sz)


@contextmanager
def get_scratch_analysis_folder(info: ts.AppInfoForAnalysisTy) -> Iterator[str]:
    """Creates a temp subfolder in the analysis folder

    Use it in a with statement to have the temp folder and its
    contents be cleaned up once we're done with it
    """
    analysis_folder = info.get_local_analysis_folder()
    scratch_folder = mkdtemp(dir=analysis_folder)

    yield scratch_folder

    if os.getenv('DONT_REMOVE_FILES'):
        return

    delete_folder(scratch_folder)
