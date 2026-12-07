#!/usr/bin/env python3
"""appdir.py <command> <dir> [options]

A library is one directory, and every command takes it:

  app.toml    what to build: name, public headers, sources, flags
  src/        the library, put there by you or copied in by init --src
  harness/    harness.c the pipeline wrote, or one to replay
  corpus/     the harness's test inputs
  results/    the readout, the account and the inputs found
  .brcov/   everything generated: build trees, runs, logs; safe to delete

  init DIR [--src LIB] --header H [--source F ...]   make DIR from a library
  onboard DIR [onboard.py options]   run the pipeline; the model writes the harness
  replay DIR [onboard.py options]    the same with the harness saved in harness/ and corpus/
  report DIR [RUN]                   print a run's account, of its last round

Nothing outside DIR is written.  `replay NAME` copies the example NAME into
the current directory first when no such directory exists.
"""
import argparse, json, os, re, shlex, shutil, subprocess, sys, tomllib
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
EXAMPLES = os.path.join(ROOT, 'examples')
STEPS = ('setup', 'phase1', 'stage', 'phase2', 'phase3', 'phase4', 'gaps')
APP_TOML = """# What the pipeline builds.  Paths are relative to src/.
name = %(name)s
# Public headers; "h:LO-HI" limits the public declarations to those lines.
headers = %(headers)s
# Library .c files to compile; a header-only library has none.
sources = %(sources)s
# Extra include directories.  Directories of the public headers, and of any
# library header a system header would otherwise shadow, are added for you.
include = %(include)s
# Headers to take from the system although the library has one of that name.
system_headers = []
cflags = %(cflags)s
libs = %(libs)s
# Seconds one run of the harness may take.
timeout = %(timeout)d
"""

ARCHIVE_MAKEFILE = """SRCS := %(app)s.c%(sources)s
OBJS := $(SRCS:.c=.o)

%%.o : %%.c
\t$(CC) -c $(CPPFLAGS) $(CFLAGS)%(cflags)s -I.%(includes)s $< -o $@

%(app)s: $(OBJS)
\t$(CC) $(LDFLAGS) -o %(app)s $(OBJS)%(libs)s

clean:
\t$(RM) %(app)s $(OBJS)

install: %(app)s
\tmkdir -p $(PREFIX)/bin
\tcp %(app)s $(PREFIX)/bin
"""

BASE_MAKEFILE = """ifndef HYBRID_DIR
\tHYBRID_DIR := $(realpath ../../..)
\tAPP_DIR := $(realpath .)
\tPATH := $(PATH):$(APP_DIR)/install/bin
\texport PATH APP_DIR HYBRID_DIR
endif

ifeq ($(notdir $(APP_DIR)),base)
\t$(error Please do not build in the base directory. Copy the contents to a new location and build there.)
endif

all: %(app)s

# Target definitions
include $(HYBRID_DIR)/scripts/Makefile.in

build/%(app)s/Makefile: | build
\tcd build && cp -r $(HYBRID_DIR)/archives/%(app)s .

unpack: build/%(app)s/Makefile

%(app)s: build/%(app)s/Makefile
\tCC=$(CC) CXX=$(CXX) LD=$(LD) \\
\t\tCPPFLAGS="$(CPPFLAGS)" \\
\t\tCFLAGS="$(CFLAGS)" \\
\t\tLDFLAGS="$(LDFLAGS)" \\
\t\t$(MAKE) -C build/%(app)s
\tPREFIX=$(APP_DIR)/install \\
\t\t$(MAKE) -C build/%(app)s install
"""

APP_INFO = """from util.app_info.app_info_util import (
    AppInfo,
    AppInfoParams,
)


def get_app_info(app_args: AppInfoParams) -> AppInfo:
    return AppInfo(
        app_name='%(app)s',
        exe_name='%(app)s',
        soft_timeout=%(timeout)d,
        hard_timeout=%(timeout)d,
        disable_critical_bytes=True
    )
"""


def full_name(short): return 'tractor-%s_flipper_test' % short


def load(d):
    """app.toml of library directory d, checked."""
    p = os.path.join(d, 'app.toml')
    if not os.path.isfile(p): sys.exit('%s is not a library directory: no app.toml (make one with: brcov init)' % d)
    cfg = tomllib.load(open(p, 'rb'))
    for k, v in (('sources', []), ('include', []), ('system_headers', []), ('cflags', ''), ('libs', ''), ('timeout', 7), ('annotations', {}), ('pipeline', {})): cfg.setdefault(k, v)
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', str(cfg.get('name', ''))): sys.exit('%s: name must be lower-case letters, digits and "-"' % p)
    if not cfg.get('headers'): sys.exit('%s: at least one public header is needed' % p)
    src = os.path.join(d, 'src')
    for h in cfg['headers']:
        if not os.path.isfile(os.path.join(src, h.partition(':')[0])): sys.exit('%s: no header %s in src/' % (p, h.partition(':')[0]))
    for f in cfg['sources']:
        if not f.endswith('.c') or not os.path.isfile(os.path.join(src, f)): sys.exit('%s: no C source %s in src/' % (p, f))
    return cfg


def _deps(src, f, flags):
    """Absolute paths of the files outside src that compiling f reads."""
    from util.paths import CLANG
    p = subprocess.run([CLANG, '-x', 'c', '-M', '-MG'] + flags + [f], cwd=src, capture_output=True, text=True)
    if not p.stdout: print('WARNING: could not list the headers of %s:\n%s' % (f, p.stderr[-500:])); return []
    names = shlex.split(p.stdout.partition(':')[2].replace('\\\n', ' '))
    return [n for n in names if os.path.isabs(n) and not os.path.realpath(n).startswith(os.path.realpath(src) + os.sep)]


def _system_dirs():
    """The compiler's own include directories, longest first."""
    from util.paths import CLANG
    err = subprocess.run([CLANG, '-x', 'c', '-E', '-v', os.devnull], capture_output=True, text=True).stderr
    dirs = [os.path.realpath(l.strip()) for l in err.partition('search starts here:')[2].partition('End of search list')[0].splitlines() if l.startswith(' ')]
    return sorted(dirs, key=len, reverse=True)


def include_dirs(src, cfg):
    """include of app.toml, then what keeps the library's headers ahead of system ones."""
    inc = list(cfg['include'])
    for h in cfg['headers']:
        d = os.path.dirname(h.partition(':')[0])
        if d and d not in inc: inc.append(d)
    own = {}   # how an include can be spelled -> library directories that would satisfy it
    for root, _, files in os.walk(src):
        for f in files:
            if not f.endswith('.h'): continue
            parts = os.path.relpath(os.path.join(root, f), src).split(os.sep)
            for i in range(len(parts)): own.setdefault('/'.join(parts[i:]), []).append('/'.join(parts[:i]) or '.')
    sysdirs = _system_dirs()
    for _ in range(20):
        flags = ['-I.'] + ['-I' + i for i in inc] + shlex.split(cfg['cflags'])
        add = {}
        for f in cfg['sources'] + [h.partition(':')[0] for h in cfg['headers']]:
            for dep in _deps(src, f, flags):
                dep = os.path.realpath(dep)
                name = next((os.path.relpath(dep, s) for s in sysdirs if dep.startswith(s + os.sep)), None)
                if name in own and name not in cfg['system_headers']: add[name] = (dep, own[name])
        if not add: return inc
        for name, (dep, dirs) in sorted(add.items()):
            if len(dirs) > 1:
                sys.exit('app.toml: <%s> is read from %s, and the library has one in each of: %s\n'
                         'name the directory to use in include, or the header in system_headers to keep the system one' % (name, dep, ', '.join(dirs)))
            if dirs[0] not in inc:
                inc.append(dirs[0]); print('include: %s added, so that <%s> is the library\'s and not %s' % (dirs[0], name, dep))
    sys.exit('app.toml: the include directories do not settle; name them in include')


def enter(d):
    """Point this process and its children at library directory d."""
    d = os.path.abspath(d); gen = os.path.join(d, '.brcov')
    scripts = os.path.join(os.environ.get('BENCHMARK_APPS_HOME', '/code/benchmark-apps'), 'hybrid', 'scripts')
    os.environ.update({'TRACTOR_APP_DIR': d, 'BENCHMARK_APPS_HOME': gen + '/tree', 'APP_HOME': gen + '/tree/hybrid/apps',
                       'COMFORT_FUZZ_WORK': gen + '/runs', 'COMFORT_FUZZ_LOGS': gen + '/logs'})
    sys.path.insert(0, HERE); sys.path.append(ROOT)
    return d, gen, scripts


def generate(d, gen, scripts, cfg):
    """Write what the pipeline reads about the library under .brcov/."""
    import inventory
    from util import run_settings
    short = cfg['name']; app = full_name(short); src = os.path.join(d, 'src')
    inc = include_dirs(src, cfg)
    for sub in ('tree', 'app_info', 'input_first'): shutil.rmtree(os.path.join(gen, sub), ignore_errors=True)
    hybrid = os.path.join(gen, 'tree', 'hybrid'); archive = os.path.join(hybrid, 'archives', app)
    shutil.copytree(scripts, os.path.join(hybrid, 'scripts'))
    shutil.copytree(src, archive, symlinks=False, ignore=shutil.ignore_patterns('.git'))
    open(os.path.join(archive, 'Makefile'), 'w').write(ARCHIVE_MAKEFILE % {
        'app': app, 'sources': ''.join(' ' + f for f in cfg['sources']), 'cflags': ' ' + cfg['cflags'] if cfg['cflags'] else '',
        'includes': ''.join(' -I' + i for i in inc), 'libs': ' ' + cfg['libs'] if cfg['libs'] else ''})
    if os.path.exists(os.path.join(archive, app + '.c')): os.remove(os.path.join(archive, app + '.c'))
    base = os.path.join(hybrid, 'apps', app, 'base')
    os.makedirs(os.path.join(base, 'analysis', 'corpus'))
    open(os.path.join(base, 'Makefile'), 'w').write(BASE_MAKEFILE % {'app': app})
    info = app.replace('-', '_') + '_info'
    os.makedirs(os.path.join(gen, 'app_info'))
    open(os.path.join(gen, 'app_info', info + '.py'), 'w').write(APP_INFO % {'app': app, 'timeout': cfg['timeout']})
    headers, public = [], {}
    for h in cfg['headers']:
        name, _, rng = h.partition(':')
        lo, hi = (int(x) for x in rng.split('-')) if rng else (1, sum(1 for _ in open(os.path.join(src, name), errors='replace')))
        headers.append(name); public[name] = [lo, hi]
    entry = {'info': info, 'cert_sources': cfg['sources'] or headers, 'ignore_regex': re.escape(app).replace('\\-', '-') + r'\.c$'}
    if not cfg['sources']: entry['header_only'] = True
    entry.update(cfg['pipeline'])
    man = {k: v for k, v in run_settings.load(run_settings.SHIPPED).items() if k in ('defaults', 'variants')}
    man['apps'] = {app: entry}
    json.dump(man, open(os.path.join(gen, 'manifest.json'), 'w'), indent=1)
    os.makedirs(os.path.join(gen, 'input_first'))
    json.dump({'app': app, 'headers': headers, 'public_lines': public, 'annotations': cfg['annotations'], 'include': inc, 'cflags': cfg['cflags']},
              open(os.path.join(gen, 'input_first', 'app.json'), 'w'), indent=1)
    api = inventory.build(short, archive)
    json.dump(api, open(os.path.join(gen, 'input_first', 'api.json'), 'w'), indent=1)
    return api


def export(d, gen, short, run, harness):
    """Copy what a finished run produced into the library directory; -> the harness a further round extended, if kept in results/."""
    def ifdir(r): return '%s/runs/arms_param/%s/%s/input_first' % (gen, r, full_name(short))
    if not os.path.exists(ifdir(run) + '/phase4.json'): return None
    try: book = json.load(open(ifdir(run) + '/rounds.json'))
    except (OSError, ValueError): book = {}
    last = book.get('last') or run; IF = ifdir(last)
    seeds = [ifdir(run)] + [ifdir(r['run']) for r in book.get('rounds', []) if not r.get('failed')]
    if harness:
        os.makedirs(d + '/harness', exist_ok=True)
        for f in ('harness.c', 'CONSTANTS', 'NOTES.md'):
            if os.path.exists('%s/sandbox/%s' % (IF, f)): shutil.copy('%s/sandbox/%s' % (IF, f), d + '/harness')
        shutil.rmtree(d + '/corpus', ignore_errors=True); shutil.copytree(IF + '/sandbox/tests', d + '/corpus')
    shutil.rmtree(d + '/results', ignore_errors=True); os.makedirs(d + '/results')
    for s in seeds:
        if os.path.isdir(s + '/phase4/seeds'): shutil.copytree(s + '/phase4/seeds', d + '/results/seeds', dirs_exist_ok=True)
    extended = '' if harness or last == run else 'results/harness.c'
    if extended: shutil.copy(IF + '/sandbox/harness.c', d + '/results/harness.c')
    texts = {'report.txt': subprocess.run([sys.executable, HERE + '/phase4.py', short, last, 'report'], capture_output=True, text=True).stdout}
    for f in ('phase3.json', 'phase4.json'): texts[f] = open('%s/%s' % (IF, f)).read()
    for f, text in texts.items():
        open('%s/results/%s' % (d, f), 'w').write(text.replace(os.path.realpath(d) + '/', '').replace(d + '/', ''))
    return extended


def cmd_init(argv):
    ap = argparse.ArgumentParser(prog='brcov init')
    ap.add_argument('dir')
    ap.add_argument('--src', help='directory holding the library, copied to DIR/src as it is (default: DIR/src is there already)')
    ap.add_argument('--header', action='append', required=True, help='public header, relative to the library, optionally H:LO-HI (repeat)')
    ap.add_argument('--source', action='append', default=[], help='library .c file to compile, relative to the library (repeat)')
    ap.add_argument('--include', action='append', default=[], help='extra include directory, relative to the library (repeat)')
    ap.add_argument('--cflags', default='', help='extra compiler flags for the library and the harness')
    ap.add_argument('--libs', default='', help='extra link flags, for example -lm')
    ap.add_argument('--timeout', type=int, default=7, help='seconds one run of the harness may take')
    ap.add_argument('--name', help='name in reports (default: the directory name)')
    a = ap.parse_args(argv)
    name = a.name or os.path.basename(os.path.abspath(a.dir))
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', name): sys.exit('name %r: lower-case letters, digits and "-" (give one with --name)' % name)
    src = os.path.join(a.dir, 'src')
    if os.path.exists(os.path.join(a.dir, 'app.toml')): sys.exit('%s is a library directory already' % a.dir)
    if a.src is None:
        if not os.path.isdir(src): sys.exit('no directory %s: put the library there, or give --src' % src)
    else:
        if not os.path.isdir(a.src): sys.exit('no directory %s' % a.src)
        if os.path.exists(src): sys.exit('%s exists already: leave --src out to use it' % src)
        os.makedirs(a.dir, exist_ok=True)
        shutil.copytree(a.src, src, symlinks=False, ignore=shutil.ignore_patterns('.git'))
    q = json.dumps
    open(os.path.join(a.dir, 'app.toml'), 'w').write(APP_TOML % {
        'name': q(name), 'headers': q(a.header), 'sources': q(a.source), 'include': q(a.include),
        'cflags': q(a.cflags), 'libs': q(a.libs), 'timeout': a.timeout})
    d, gen, scripts = enter(a.dir)
    api = generate(d, gen, scripts, load(d))
    if not api['counts']['functions']: print('WARNING: no public function found in', ', '.join(a.header))
    print('library directory %s: app.toml, src/' % a.dir)
    print('public API: %(functions)d functions, %(params)d parameters, %(structs)d structs' % api['counts'])
    print('next: brcov onboard %s' % a.dir)


def cmd_run(cmd, argv):
    ap = argparse.ArgumentParser(prog='brcov ' + cmd, add_help=False)
    ap.add_argument('dir'); ap.add_argument('--name', default='run')
    ap.add_argument('--from', dest='first', choices=STEPS, default='setup')
    ap.add_argument('--to', dest='last', choices=STEPS, default='gaps')
    ap.add_argument('--force', action='store_true')
    if not argv or argv[0] in ('-h', '--help'): sys.exit(subprocess.run([sys.executable, HERE + '/onboard.py', '--help']).returncode)
    a, rest = ap.parse_known_args(argv)
    if cmd == 'replay' and not os.path.exists(a.dir) and '/' not in a.dir.strip('/') and os.path.isdir(os.path.join(EXAMPLES, a.dir)):
        shutil.copytree(os.path.join(EXAMPLES, a.dir), a.dir); print('example %s copied to %s' % (a.dir, os.path.abspath(a.dir)), flush=True)
    d, gen, scripts = enter(a.dir); cfg = load(d); short = cfg['name']
    os.environ['TRACTOR_CMD'] = 'brcov %s %s' % (cmd, a.dir)
    saved = os.path.isfile(d + '/harness/harness.c')
    if cmd == 'replay' and not saved: sys.exit('%s has no harness/harness.c to replay; brcov onboard writes one' % a.dir)
    if cmd == 'onboard' and saved and a.first in ('setup', 'phase1') and not a.force:
        sys.exit('%s has a harness already: brcov replay runs it again, brcov onboard --force has the model write a new one' % a.dir)
    if a.first == 'setup': generate(d, gen, scripts, cfg)
    elif not os.path.isdir(gen + '/tree'): sys.exit('%s has not been set up: run without --from' % a.dir)
    run = [sys.executable, HERE + '/onboard.py', short, '--name', a.name, '--from', a.first, '--to', a.last]
    run += (['--force'] if a.force or cmd == 'replay' else []) + (['--harness-from', d] if cmd == 'replay' else []) + rest
    from util import launch
    rc = launch.run(run, cwd=os.getcwd()).rc
    if rc: sys.exit(rc)
    kept = export(d, gen, short, a.name, harness=cmd == 'onboard') if a.last in ('phase4', 'gaps') else None
    if kept is not None:
        print('results in %s/results%s' % (a.dir, ', harness in %s/harness and %s/corpus' % (a.dir, a.dir) if cmd == 'onboard' else ''))
        if kept: print('the harness as the further rounds extended it is %s/%s; %s/harness is as it was' % (a.dir, kept, a.dir))


def cmd_report(argv):
    if not 1 <= len(argv) <= 2: sys.exit('usage: brcov report DIR [RUN]')
    d, gen, scripts = enter(argv[0]); cfg = load(d)
    sys.exit(subprocess.run([sys.executable, HERE + '/onboard.py', cfg['name'], '--name', argv[1] if len(argv) > 1 else 'run', '--report']).returncode)


if __name__ == '__main__':
    cmd, argv = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ('help', [])
    if cmd == 'init': cmd_init(argv)
    elif cmd in ('onboard', 'replay'): cmd_run(cmd, argv)
    elif cmd == 'report': cmd_report(argv)
    else: sys.exit(__doc__)
