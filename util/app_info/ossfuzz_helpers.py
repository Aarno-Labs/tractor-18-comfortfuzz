import os
from typing import (
    Optional, NamedTuple,
)


def to_importable(raw_module_string: str) -> str:
    """Replaces import-incompatible chars in `raw_module_string`

    >>> to_importable("hello-ng")
    'hello_DASH_ng'

    >>> to_importable("hello")
    'hello'

    >>> to_importable("hello.c.o.d")
    'hello_DOT_c_DOT_o_DOT_d'

    >>> to_importable("hello-ng.com")
    'hello_DASH_ng_DOT_com'
    """
    return raw_module_string.replace("-", "_DASH_").replace(".", "_DOT_")


def from_importable(importable_module_string: str) -> str:
    """Reverts what `to_importable()` does.

    >>> from_importable("hello_DOT_c_DOT_o_DOT_d")
    'hello.c.o.d'

    >>> from_importable("hello")
    'hello'

    >>> from_importable("hello_DASH_ng")
    'hello-ng'

    >>> from_importable("hello_DASH_ng_DOT_com")
    'hello-ng.com'
    """
    return importable_module_string.replace("_DASH_", "-").replace("_DOT_", ".")


def glob_pattern_for(seed_path: str) -> str:
    """Returns a glob pattern to help find corpus seed files

    >>> glob_pattern_for("decompress_frame_fuzzer_seed_corpus.zip")
    '*decompress_frame_fuzzer_seed_corpus*.zip'
    """
    base_name, extension = os.path.splitext(seed_path)
    return f"*{base_name}*{extension}"


def to_module_name(project: str,
                   program: str,
                   prefix: str = "ossfuzz",
                   separator: str = "__") -> str:
    """Returns an import-compatible module name for the passed args.

    It looks like `ossfuzz__PROJECT__PROGRAM`

    >>> to_module_name("zlib-ng", "fuzzer_example_flush.c.o.d")
    'ossfuzz__zlib_DASH_ng__fuzzer_example_flush_DOT_c_DOT_o_DOT_d'
    """
    normalized_app_name = to_importable(project)
    normalized_program = to_importable(program)
    return f"{prefix}{separator}{normalized_app_name}{separator}{normalized_program}"


class ProjectProgram(NamedTuple):
    """Convenience class for passing around project/program pairs"""
    project: str
    program: str


def from_module_name(module_name: str) -> Optional[ProjectProgram]:
    """Returns a `ProjectProgram` instance for valid `module_name`.

    Returns `None` otherwise

    >>> from_module_name('ossfuzz__hello__program_fuzz')
    ProjectProgram(project='hello', program='program_fuzz')

    >>> from_module_name('') is None
    True

    >>> from_module_name('abc_no_workarooo') is None
    True
    """
    try:
        _, project, program = module_name.split("__")
    except Exception:
        return None
    else:
        return ProjectProgram(project=project, program=program)
