"""A library's own headers are read ahead of system headers of the same name.

The stand-in for a bundled libpng is a library that ships its own stdio.h in
a subdirectory: every system has one, so the test needs no extra package.
"""
import os
import sys

import pytest

from util.paths import CLANG

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'onboarding', 'input_first'))
import appdir  # noqa: E402

pytestmark = pytest.mark.skipif(not os.path.exists(CLANG), reason='needs the toolchain')


def library(tmp_path, dirs):
    src = tmp_path / 'src'
    src.mkdir()
    for d in dirs:
        (src / d).mkdir()
        (src / d / 'stdio.h').write_text('#define OWN_STDIO 1\n')
    (src / 'api.h').write_text('int api_run(int);\n')
    (src / 'a.c').write_text('#include "api.h"\n#include <stdio.h>\nint api_run(int x) { return x; }\n')
    return str(src)


def cfg(**kw):
    return dict({'headers': ['api.h'], 'sources': ['a.c'], 'include': [], 'cflags': '', 'system_headers': []}, **kw)


def test_own_header_in_a_subdirectory_wins(tmp_path):
    assert appdir.include_dirs(library(tmp_path, ['compat']), cfg()) == ['compat']


def test_system_header_kept_when_named(tmp_path):
    assert appdir.include_dirs(library(tmp_path, ['compat']), cfg(system_headers=['stdio.h'])) == []


def test_two_candidates_is_an_error(tmp_path):
    with pytest.raises(SystemExit, match='compat'):
        appdir.include_dirs(library(tmp_path, ['compat', 'other']), cfg())


def test_named_directory_settles_two_candidates(tmp_path):
    assert appdir.include_dirs(library(tmp_path, ['compat', 'other']), cfg(include=['other'])) == ['other']


def test_public_header_directory_is_added(tmp_path):
    src = library(tmp_path, [])
    os.makedirs(src + '/include'); os.rename(src + '/api.h', src + '/include/api.h')
    assert appdir.include_dirs(src, cfg(headers=['include/api.h:1-1'])) == ['include']
