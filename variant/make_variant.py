"""Create (or refresh) one app in a harness-variant work tree.

A variant tree /code/work/param/<variant>/ holds scripts/, archives/<app>
(the library sources plus the variant harness) and apps/<app>/base (the
seed corpus with the parameter block prepended).  prepare.py -F builds the
default instance from base.  The pinned /code/work/hybrid tree is only read.

Usage: make_variant.py <variant> <app-dir-name>
         [--from-variant V]      copy archives and base from variant V instead of hybrid
         [--harness FILE]        replace the harness source in the archive
         [--block HEX]           prepend these bytes to every base seed
         [--extra-seeds DIR]     add these files to the base corpus (already blocked)
         [--src-tree DIR]        default $BENCHMARK_APPS_HOME/hybrid
"""
import argparse, os, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from util.paths import BENCHMARK_APPS, WORK_DIR   # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('variant'); ap.add_argument('app')
ap.add_argument('--from-variant'); ap.add_argument('--harness'); ap.add_argument('--block', default='')
ap.add_argument('--extra-seeds'); ap.add_argument('--src-tree', default=os.path.join(BENCHMARK_APPS, 'hybrid'))
ap.add_argument('--seed-dir', default='corpus')
ap.add_argument('--harness-name', help='file name of the harness inside the archive (default <app>.c)')
a = ap.parse_args()

root = '%s/param/%s' % (WORK_DIR, a.variant)
src = '%s/param/%s' % (WORK_DIR, a.from_variant) if a.from_variant else a.src_tree
os.makedirs(root, exist_ok=True)
if not os.path.isdir(os.path.join(root, 'scripts')):
    shutil.copytree(os.path.join(a.src_tree, 'scripts'), os.path.join(root, 'scripts'))

arch = os.path.join(root, 'archives', a.app)
shutil.rmtree(arch, ignore_errors=True)
shutil.copytree(os.path.join(src, 'archives', a.app), arch, symlinks=False)
if a.harness:
    harness_name = a.harness_name or (a.app + ('.cpp' if os.path.exists(os.path.join(arch, a.app + '.cpp')) else '.c'))
    shutil.copy(a.harness, os.path.join(arch, harness_name))
    print('harness ->', os.path.join(arch, harness_name))

appdir = os.path.join(root, 'apps', a.app)
for sub in ('default', 'afl'):
    shutil.rmtree(os.path.join(appdir, sub), ignore_errors=True)
base = os.path.join(appdir, 'base')
shutil.rmtree(base, ignore_errors=True)
shutil.copytree(os.path.join(src, 'apps', a.app, 'base'), base, symlinks=False)

corpus = os.path.join(base, 'analysis', a.seed_dir)
block = bytes.fromhex(a.block)
n = 0
for f in sorted(os.listdir(corpus)):
    p = os.path.join(corpus, f)
    if f.endswith('.calcs'):
        os.remove(p); continue
    if not os.path.isfile(p): continue
    if block:
        data = open(p, 'rb').read()
        open(p, 'wb').write(block + data)
    n += 1
m = 0
if a.extra_seeds:
    for f in sorted(os.listdir(a.extra_seeds)):
        p = os.path.join(a.extra_seeds, f)
        if os.path.isfile(p) and not f.endswith('.calcs'):
            shutil.copy(p, corpus); m += 1
print('%s/%s: %d seeds blocked with %d bytes, %d extra seeds' % (a.variant, a.app, n, len(block), m))
