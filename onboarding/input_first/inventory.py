#!/usr/bin/env python3
"""API inventory for the input-first harness: apps/<short>/app.json -> apps/<short>/api.json.

    inventory.py <short> [--src DIR]      DIR holds the public header(s); default the app's archive in the app tree

api.json = {app, headers, functions: [{name, ret, variadic, header, line, params: [{name, type, desugared}]}],
            structs: [{name, header, line, fields: [{name, type, desugared}]}], enums: [{name, constants: [...]}],
            counts: {functions, params, structs, fields}}
Built from `clang -Xclang -ast-dump=json` alone (no model call). The public set is every function, struct and enum
declared inside app.json's public_lines range of each header (confirmed once per app: single-header libraries
declare their internal functions in the same file). The inventory is the denominator of phase 1 and the reference
of check.py; the model is not given it.
"""
import argparse, json, os, re, shlex, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.abspath(os.path.join(HERE, '..', '..')))
from util.paths import BENCHMARK_APPS, CLANG, GEN_DIR  # noqa: E402


def app_dir(short): return os.path.join(GEN_DIR, 'input_first') if GEN_DIR else os.path.join(HERE, 'apps', short)
def load_cfg(short): return json.load(open(os.path.join(app_dir(short), 'app.json')))
def load_api(short): return json.load(open(os.path.join(app_dir(short), 'api.json')))


def _line(loc, state):
    """Source (file, line) of a decl; the AST dump only repeats file/line when they change."""
    for part in ([loc[k] for k in ('spellingLoc', 'expansionLoc') if k in loc] or [loc]):   # a macro-expanded decl: the dump prints both, in this order; the decl is where it expands
        if 'file' in part: state['file'] = part['file']
        if 'line' in part: state['line'] = part['line']
    return state.get('file'), state.get('line')


def _walk_locs(node, state):
    """Advance the file/line state through a subtree we do not otherwise read."""
    for k in ('loc',):
        if k in node: _line(node[k], state)
    r = node.get('range', {})
    for k in ('begin', 'end'):
        if k in r: _line(r[k], state)
    for c in node.get('inner', []) or []: _walk_locs(c, state)


def _ty(t): return {'type': t.get('qualType'), 'desugared': t.get('desugaredQualType') or t.get('qualType')}


def build(short, src):
    cfg = load_cfg(short)
    out = {'app': cfg['app'], 'headers': cfg['headers'], 'functions': [], 'structs': [], 'enums': [], 'anon_records': []}
    for hdr in cfg['headers']:
        lo, hi = cfg['public_lines'][hdr]
        path = os.path.join(src, hdr)
        flags = ['-I' + os.path.join(src, i) for i in cfg.get('include', [])] + shlex.split(cfg.get('cflags', ''))
        p = subprocess.run([CLANG, '-x', 'c', '-fsyntax-only', '-include', 'stddef.h', '-I', src] + flags + ['-Xclang', '-ast-dump=json', path], capture_output=True, text=True)
        if p.returncode: sys.exit('clang failed on %s:\n%s' % (path, p.stderr[-2000:]))
        state, seen = {}, set()
        for d in json.loads(p.stdout)['inner']:
            f, line = _line(d.get('loc', {}), state)
            public = f and os.path.realpath(f) == os.path.realpath(path) and lo <= (line or 0) <= hi
            k, name = d['kind'], d.get('name')
            if k == 'TypedefDecl' and name and re.match(r'(struct|union) ', d['type'].get('qualType', '')) and d['type'].get('desugaredQualType') == name and name not in out['anon_records']:
                out['anon_records'].append(name)   # typedef struct { ... } name;  passed by value it is not a scalar
            if public and name and (k, name) not in seen:
                if k == 'FunctionDecl':
                    seen.add((k, name))
                    out['functions'].append({'name': name, 'ret': d['type']['qualType'].split('(')[0].strip(), 'header': hdr, 'line': line,
                                             'variadic': bool(d.get('variadic')),
                                             'params': [{'name': c.get('name') or 'arg%d' % i, **_ty(c['type'])}
                                                        for i, c in enumerate(x for x in d.get('inner', []) if x['kind'] == 'ParmVarDecl')]})
                elif k == 'RecordDecl' and d.get('completeDefinition'):
                    seen.add((k, name))
                    out['structs'].append({'name': name, 'kind': d.get('tagUsed', 'struct'), 'header': hdr, 'line': line,
                                           'fields': [{'name': c['name'], **_ty(c['type'])} for c in d.get('inner', []) if c['kind'] == 'FieldDecl' and c.get('name')]})
                elif k == 'EnumDecl':
                    seen.add((k, name))
                    out['enums'].append({'name': name, 'constants': [c['name'] for c in d.get('inner', []) if c['kind'] == 'EnumConstantDecl']})
            _walk_locs(d, state)
    for f in out['functions']:   # the return type is the function type minus its parameter list
        f['ret'] = f['ret'].rstrip()
        if any('va_list' in p['desugared'] or 'va_list' in p['type'] for p in f['params']): f['variadic'] = True   # a va_list parameter: not wrappable, treated like a variadic function
    out['counts'] = {'functions': len(out['functions']), 'params': sum(len(f['params']) for f in out['functions']),
                     'structs': len(out['structs']), 'fields': sum(len(s['fields']) for s in out['structs'])}
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('short'); ap.add_argument('--src')
    A = ap.parse_args()
    src = A.src or os.path.join(BENCHMARK_APPS, 'hybrid', 'archives', load_cfg(A.short)['app'])
    api = build(A.short, src)
    json.dump(api, open(os.path.join(app_dir(A.short), 'api.json'), 'w'), indent=1)
    print(A.short, api['counts'])
    for f in api['functions']: print(' ', f['ret'], f['name'], '(' + ', '.join('%s %s' % (p['type'], p['name']) for p in f['params']) + ')')
    for s in api['structs']: print('  struct', s['name'], '{' + '; '.join('%s %s' % (x['type'], x['name']) for x in s['fields']) + '}')
