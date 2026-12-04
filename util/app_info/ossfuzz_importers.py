"""CSV module importer.

Dynamically converts CSV rows into valid Python modules.

Leverages the Python module-import machinery exposed by `importlib`.

See https://docs.python.org/3/library/importlib.html
"""
import csv
import os
import sys
from importlib.abc import (
    MetaPathFinder,
    Loader,
)
from importlib.machinery import ModuleSpec
from pathlib import Path
from types import ModuleType
from typing import (
    Optional, Mapping, Any, Generator, Sequence, Union
)

from util.app_info.ossfuzz_helpers import (
    to_importable,
    from_module_name,
    to_module_name,
    glob_pattern_for,
)
from util.app_info.app_info_util import (
    AppInfoParams,
    OSSFuzzInfo,
)


# Use env var to allow for customization.
OSSFUZZ_MODULES_PATH = Path(os.getenv("OSSFUZZ_MODULES_PATH",
                                      str(Path(__file__).parent / "ossfuzz_modules.csv")))


def entry_list_gen() -> Generator[Mapping[str, str], None, None]:
    """Iterator over all the CSV rows"""
    yield from csv.DictReader(OSSFUZZ_MODULES_PATH.open(mode="r"), delimiter="\t")


def module_name_list_gen() -> Generator[str, None, None]:
    """Iterator over all the module names we can build from the CSV rows"""
    for entry in entry_list_gen():
        yield to_module_name(project=entry['project'], program=entry['program'])


def entry_for(project: str, program: str) -> Optional[Mapping[str, Any]]:
    """Returns the CSV entry for the passed args.

    Returns `None` if not found.
    """
    # Note: while using a simple CSV file is easy on the human eye,
    # having to sequentially traverse it in order to *perhaps* find a
    # particular row is obviously not super efficient.
    #
    # We might want to consider other storage mechanism in the future
    # should this become a problem.
    for row in entry_list_gen():
        row_project = to_importable(row['project'])
        row_program = to_importable(row['program'])
        row_corpus = row['corpus']

        # Case: we've found the project/program combo in the CSV,
        # plus their corpus file name is non-empty
        if project == row_project and program == row_program and row_corpus.strip():
            return row

    # Case: project/program not found.
    return None


class InjectPipelineModuleFinder(MetaPathFinder):
    """Finds 'Python-modules' in the CSV file."""


    def __init__(self, allowed_package: str = "util.app_info"):
        """Only works on a specific Python package, for paranoia.

        We don't want to interfere with packages we don't necessarily own.
        """
        self.allowed_package = allowed_package


    def find_spec(self,
                  fullname: str,
                  path: Optional[Sequence[Union[bytes, str]]],
                  target: Optional[ModuleType] = None) -> Optional[ModuleSpec]:
        """Returns a `ModuleSpec` whenever `name` matches a CSV row.

        Returns `None` otherwise.
        """
        # We only care about our allowed package
        if not fullname.startswith(self.allowed_package):
            return None

        # We've got a matching module: strip off the package name.
        module_name = fullname.replace(self.allowed_package, "", 1).strip(".")

        # See if the `module_name` is actually valid.
        project_program = from_module_name(module_name=module_name)
        if not project_program:
            return None

        # OK, now try to get a CSV entry.
        entry = entry_for(project=project_program.project,
                          program=project_program.program)

        return (
            # Return a `ModuleSpec` if we got a matching CSV row.
            ModuleSpec(name=fullname,
                       loader=InjectPipelineModuleLoader(**entry))
            if entry
            # Otherwise, return `None` to tell Python to keep searching.
            else None
        )


class InjectPipelineModuleLoader(Loader):
    """Loads a `Python-module` off the CSV file."""


    def __init__(self, project: str, program: str, corpus: str):
        """Presets the module's project/program/corpus."""
        self.project = project
        self.program = program
        self.corpus = corpus


    def exec_module(self, module: ModuleType) -> None:
        """Tweaks the passed `module` before returning."""
        seed_path_glob_pattern = glob_pattern_for(seed_path=self.corpus)
        base_module_name = to_module_name(project=self.project, program=self.program)

        # Set essential comfortfuzz function.
        def get_app_info(app_args: AppInfoParams) -> OSSFuzzInfo:
            return OSSFuzzInfo(
                app_name=self.project,
                program=self.program,
                app_args=app_args,
                seed_path_glob_pattern=seed_path_glob_pattern,
                base_module_name=base_module_name,
                disable_critical_bytes=True,
            )

        setattr(module, "get_app_info", get_app_info)


# Define a singleton finder for convenience.
SINGLETON_FINDER = InjectPipelineModuleFinder()


def csv_import_enable() -> None:
    """Enables CSV importing."""
    # Add it only once.
    if SINGLETON_FINDER in sys.meta_path:
        return
    sys.meta_path.append(SINGLETON_FINDER)


def csv_import_disable() -> None:
    """Disables CSV importing"""
    try:
        sys.meta_path.remove(SINGLETON_FINDER)
        return
    except ValueError:
        # Don't die if not yet enabled.
        return
