"""App bundles: a directory with app.toml, src/build.sh and seeds/.

A bundle is what an evaluator supplies for an application we have never
seen.  `install` turns it into the layout the pipeline expects under the
work tree, and `info_constructor` builds its AppInfo at runtime so no module
needs to be added to util/app_info.  The format is documented in
docs/bundle-spec.md of the comfort-fuzz-release repository.
"""
import os
import re
import shutil
import tomllib
from typing import Any, Dict, List, Optional

from util.app_info.app_info_util import AppInfo, AppInfoParams

WORK = os.environ.get('DIODE_WORK', '/work')
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_.-]{0,63}$')


class BundleError(Exception):
    """app.toml or the bundle layout is invalid; str() is the reason."""


def bundles_dir() -> str:
    return os.path.join(WORK, 'bundles')


def bundle_dir(name: str) -> str:
    return os.path.join(bundles_dir(), name)


def hybrid_dir() -> str:
    return os.path.join(WORK, 'hybrid')


def find(name: str) -> Optional[str]:
    """The bundle directory for an app name, or None if there is none."""
    d = bundle_dir(name)
    return d if os.path.isfile(os.path.join(d, 'app.toml')) else None


def load(path: str) -> Dict[str, Any]:
    """Parse and validate app.toml in the bundle at path."""
    toml = os.path.join(path, 'app.toml')
    if not os.path.isfile(toml):
        raise BundleError("no app.toml in %s" % path)
    try:
        with open(toml, 'rb') as f:
            spec = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise BundleError("app.toml: %s" % e)

    for key in ('name', 'harness'):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise BundleError("app.toml: '%s' must be a non-empty string" % key)
    if not NAME_RE.match(spec['name']):
        raise BundleError("app.toml: 'name' must match %s" % NAME_RE.pattern)
    if '/' in spec['harness']:
        raise BundleError("app.toml: 'harness' is a file name, not a path")
    spec.setdefault('timeout', 7)
    if not isinstance(spec['timeout'], int) or spec['timeout'] < 1:
        raise BundleError("app.toml: 'timeout' must be a positive integer")
    spec.setdefault('args', '@@')
    if not isinstance(spec['args'], str) or spec['args'].count('@@') != 1:
        raise BundleError("app.toml: 'args' must contain exactly one '@@'")
    src = spec.setdefault('source', {})
    if not isinstance(src, dict):
        raise BundleError("app.toml: [source] must be a table")
    for key in ('include', 'exclude'):
        val = src.setdefault(key, [])
        if not isinstance(val, list) or not all(isinstance(v, str) for v in val):
            raise BundleError("app.toml: source.%s must be a list of strings" % key)

    spec.setdefault('harness_style', 'main')
    if spec['harness_style'] not in ('main', 'libfuzzer'):
        raise BundleError("app.toml: 'harness_style' must be 'main' or 'libfuzzer'")
    for key in ('variant', 'variant_cflags', 'dfsan_options'):
        spec.setdefault(key, '')
        if not isinstance(spec[key], str):
            raise BundleError("app.toml: '%s' must be a string" % key)
    # dfsan_options: comma-separated DFSAN_OPTIONS for every traced run, e.g.
    # "taint_on=fread" when the target reads other files than its input with
    # read(2) (libgit2 parses the repo config, 7640 tainted records before the
    # first transport branch, so every transport site sat past the prefix cap).
    if 'trace_filename' in spec['dfsan_options']:
        raise BundleError("app.toml: 'dfsan_options' may not set trace_filename")
    # bad_bytes: byte values the string mutator never uses as filler.  Any
    # byte the target searches for on its own (memchr(.., '\n'), strchr) must
    # be listed, or the mutator refuses the strstr/strchr model ("Found needle
    # with only one character"); 0 belongs here for any C-string input.
    spec.setdefault('bad_bytes', [])
    if (not isinstance(spec['bad_bytes'], list)
            or not all(isinstance(b, int) and 0 <= b <= 255 for b in spec['bad_bytes'])):
        raise BundleError("app.toml: 'bad_bytes' must be a list of integers 0..255")
    if not os.path.isdir(os.path.join(path, 'src')):
        raise BundleError("missing src/ directory")
    if spec['harness_style'] == 'libfuzzer':
        spec['fuzz_source'] = find_fuzz_source(path, spec.get('fuzz_source'))
    spec['_path'] = path
    return spec


def find_fuzz_source(path: str, given: Optional[str]) -> str:
    """The src/ file defining LLVMFuzzerTestOneInput, relative to src/."""
    src = os.path.join(path, 'src')
    if given:
        if not os.path.isfile(os.path.join(src, given)):
            raise BundleError("app.toml: fuzz_source %s is not in src/" % given)
        return given
    hits = []
    for root, _dirs, files in os.walk(src):
        for f in files:
            if f.endswith(SOURCE_EXTS):
                fp = os.path.join(root, f)
                with open(fp, 'rb') as fh:
                    if b'LLVMFuzzerTestOneInput' in fh.read():
                        hits.append(os.path.relpath(fp, src))
    if len(hits) != 1:
        raise BundleError("harness_style = libfuzzer needs exactly one src/ file defining "
                          "LLVMFuzzerTestOneInput (found %s); set fuzz_source" % (hits or 'none'))
    return hits[0]


SOURCE_EXTS = ('.c', '.cc', '.cpp', '.cxx')
BOOTSTRAP_SIZES = (16, 256)

# Named toolchain variants: extra flags for the instrumentation pass.
VARIANTS = {
    'phi': '-mllvm -dfsan-phi-implicit',
    'store': '-mllvm -dfsan-store-implicit',
    'phi-store': '-mllvm -dfsan-phi-implicit -mllvm -dfsan-store-implicit',
}


def derive(spec: Dict[str, Any], variant: str, cflags: str) -> str:
    """Write a copy of the bundle named <name>.<variant> that builds with
    cflags; returns the new bundle directory."""
    name = '%s.%s' % (spec['name'], variant)
    if not NAME_RE.match(name):
        raise BundleError("variant name %s is not a valid app name" % name)
    dest = bundle_dir(name)
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(spec['_path'], dest, ignore=shutil.ignore_patterns('bundle.sha256'))
    toml = os.path.join(dest, 'app.toml')
    with open(toml) as f:
        text = f.read()
    head = 'name = "%s"\nvariant = "%s"\nvariant_cflags = "%s"' % (name, variant, cflags)
    text, n = re.subn(r'^name\s*=.*$', head, text, count=1, flags=re.M)
    if n != 1:
        raise BundleError("app.toml: could not rewrite the name line")
    with open(toml, 'w') as f:
        f.write(text)
    return dest


def seeds(spec: Dict[str, Any]) -> List[str]:
    d = os.path.join(spec['_path'], 'seeds')
    if not os.path.isdir(d):
        return []
    return sorted(f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f)))


# main() for a libFuzzer-style target: read the file, hand it to the target.
LIBFUZZER_MAIN = """\
/* Generated by cf: file-input driver for LLVMFuzzerTestOneInput. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerInitialize(int *argc, char ***argv) __attribute__((weak));

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (LLVMFuzzerInitialize) LLVMFuzzerInitialize(&argc, &argv);
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    rewind(f);
    if (n < 0) { fclose(f); return 1; }
    uint8_t *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); return 1; }
    fclose(f);
    buf[n] = 0;
    LLVMFuzzerTestOneInput(buf, (size_t)n);
    free(buf);
    return 0;
}
"""

# build.sh for a bundle that has none: every C/C++ file under src/, flat link.
DEFAULT_BUILD_SH = """\
#!/bin/sh
# Generated by cf: compile every source file under src/ with the supplied
# compiler and flags, link, install.  Supply your own build.sh to change this.
set -e
incs=$(find . -type d | sed 's|^|-I|' | tr '\\n' ' ')
objs=
link="$CC"
for f in $(find . -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx'); do
    o="${f%.*}.o"
    case "$f" in
        *.c) "$CC" -c $CPPFLAGS $CFLAGS $incs "$f" -o "$o" ;;
        *)   "$CXX" -c $CPPFLAGS $CXXFLAGS $incs "$f" -o "$o"; link="$CXX" ;;
    esac
    objs="$objs $o"
done
"$link" $LDFLAGS -o {harness} $objs -lm
mkdir -p "$PREFIX/bin"
cp {harness} "$PREFIX/bin/"
"""


BASE_MAKEFILE = """\
ifndef HYBRID_DIR
	HYBRID_DIR := $(realpath ../../..)
	APP_DIR := $(realpath .)
	PATH := $(PATH):$(APP_DIR)/install/bin
	export PATH APP_DIR HYBRID_DIR
endif

ifeq ($(notdir $(APP_DIR)),base)
	$(error Please do not build in the base directory. Copy the contents to a new location and build there.)
endif

all: {name}

DFSAN_EXTRA_CFLAGS = {cflags}

include $(HYBRID_DIR)/scripts/Makefile.in

build/{name}/build.sh: | build
	cp -r $(HYBRID_DIR)/archives/{name} build/

unpack: build/{name}/build.sh

# build.sh gets the instrumented compiler and flags in its environment and
# must install the harness as $PREFIX/bin/{harness}.
{name}: build/{name}/build.sh
	cd build/{name} && \\
	CC="$(CC)" CXX="$(CXX)" LD="$(LD)" \\
	CPPFLAGS="$(CPPFLAGS)" CFLAGS="$(CFLAGS)" CXXFLAGS="$(CXXFLAGS)" \\
	LDFLAGS="$(LDFLAGS)" PREFIX="$(APP_DIR)/install" \\
	sh ./build.sh
	test -x "$(APP_DIR)/install/bin/{harness}"
"""


def install(spec: Dict[str, Any]) -> str:
    """Lay the bundle out under the work tree; returns the app directory.

    archives/<name>/       the bundle's src/, plus diode_main.c for a libfuzzer
                           target and build.sh when the bundle has none
    apps/<name>/base/      generated Makefile and the seeds as analysis/corpus
                           (synthetic bootstrap inputs when there are no seeds)
    Any previous layout for the name is replaced; built instances are kept.
    """
    name = spec['name']
    hybrid = hybrid_dir()
    archive = os.path.join(hybrid, 'archives', name)
    base = os.path.join(hybrid, 'apps', name, 'base')
    corpus = os.path.join(base, 'analysis', 'corpus')

    shutil.rmtree(archive, ignore_errors=True)
    shutil.copytree(os.path.join(spec['_path'], 'src'), archive)
    if spec['harness_style'] == 'libfuzzer':
        with open(os.path.join(archive, 'diode_main.c'), 'w') as f:
            f.write(LIBFUZZER_MAIN)
    build_sh = os.path.join(archive, 'build.sh')
    spec['_generated_build'] = not os.path.isfile(build_sh)
    if spec['_generated_build']:
        with open(build_sh, 'w') as f:
            f.write(DEFAULT_BUILD_SH.replace('{harness}', spec['harness']))
    os.chmod(build_sh, 0o755)

    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(corpus)
    spec['_bootstrapped'] = not seeds(spec)
    if spec['_bootstrapped']:
        from experiments.coverage_driver import bootstrap
        for size in BOOTSTRAP_SIZES:
            bootstrap.make_input(os.path.join(corpus, 'bootstrap-%d.bin' % size), size, 'ramp')
    for s in seeds(spec):
        shutil.copy2(os.path.join(spec['_path'], 'seeds', s), corpus)
    with open(os.path.join(base, 'Makefile'), 'w') as f:
        f.write(BASE_MAKEFILE.format(name=name, harness=spec['harness'],
                                     cflags=spec.get('variant_cflags', '')))
    return os.path.join(hybrid, 'apps', name)


def make_info(spec: Dict[str, Any]) -> AppInfo:
    return AppInfo(
        app_name=spec['name'],
        exe_name=spec['harness'],
        soft_timeout=spec['timeout'],
        hard_timeout=spec['timeout'],
        app_params=spec['args'].replace('%', '%%').replace('@@', '%s'),
        disable_critical_bytes=True,
        env_vars=({'DFSAN_OPTIONS': spec['dfsan_options']}
                  if spec.get('dfsan_options') else {}),
        bad_bytes=list(spec.get('bad_bytes') or []) or None,
    )


def info_constructor(name: str):
    """An app_info constructor for the installed bundle called name."""
    path = find(name)
    if path is None:
        raise BundleError("no bundle named %s under %s" % (name, bundles_dir()))
    spec = load(path)

    def get_app_info(app_args: AppInfoParams) -> AppInfo:
        return make_info(spec)
    return get_app_info
