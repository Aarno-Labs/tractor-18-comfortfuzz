#!/usr/bin/env python3
"""Logging wrappers at the API boundary for the input-first check: api.json + app.json -> if_api_log.h.

    gen_wrap.py <short> -o if_api_log.h

The generated header includes the app's public header(s), defines one `static` wrapper per public function and then
one function-like macro per function that routes the harness's calls through the wrapper. build.sh puts
`#include "if_api_log.h"` in front of the harness translation unit only (never the library's own files), so it
works for header-only libraries as well. Before the real call each wrapper
  - appends to the file named by $IF_LOG:  C <fn>  and per parameter  P <fn> <param> <kind> <value>:
      scalar   the value                       fn / ptr   NULL or non-NULL
      bytes    hash of the pointed-to bytes when app.json annotates a length (buffers), or up to the NUL (cstrings)
      tree     hash over a bounded walk (IF_MAX_NODES) of a public struct and what it links to
    plus  F <struct>.<field> <kind> <value>  once per distinct value of every field the walk visits;
  - under ASan asserts that every annotated buffer and every out parameter is addressable for its stated length
    (__asan_region_is_poisoned). A failed assertion logs  D <fn> <param> <what>, prints IF_HARNESS_DEFECT and
    exits 97: the harness passed something that breaks memory validity.
  - a walked struct (or its annotated string) that is not addressable logs  W <fn> <param> <what>  and the walk
    stops there; the call still goes ahead. It is not fatal because the tree may have come from the library itself
    (json.h: json_extract_value leaves `start` of an empty object one past its allocation).
With a "nullable" annotation ({function: [params that accept NULL]}, read off the header once per app) a NULL in any
other pointer parameter is the same fatal defect. Pointer values are never logged, so two runs of one input give the same log.
Not handled: variadic functions (left unwrapped, listed in the header), a pointer of the wrong pointee type.
"""
import argparse, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inventory

FLOATS = {'float', 'double', 'long double'}
PRELUDE = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#if defined(__has_feature)
# if __has_feature(address_sanitizer)
#  define IF_ASAN 1
# endif
#endif
#if !defined(IF_ASAN) && defined(__SANITIZE_ADDRESS__)
# define IF_ASAN 1
#endif
#ifdef IF_ASAN
void *__asan_region_is_poisoned(void *beg, size_t size);
#endif
#ifndef IF_MAX_NODES
# define IF_MAX_NODES 4096
#endif
#define IF_NULL 0x6e756c6cULL
static int if_fd_ = -2;
static const char *if_fn_ = "", *if_par_ = "";
static int if_fd(void) {
  if (if_fd_ == -2) { const char *p = getenv("IF_LOG"); if_fd_ = p ? open(p, O_WRONLY | O_CREAT | O_APPEND, 0644) : -1; }
  return if_fd_;
}
static void if_line(const char *tag, const char *a, const char *b, const char *kind, uint64_t v) {
  char buf[320];
  int n = snprintf(buf, sizeof buf, "%s\t%s\t%s\t%s\t%016llx\n", tag, a, b, kind, (unsigned long long)v);
  if (if_fd() >= 0 && n > 0) { if (write(if_fd(), buf, (size_t)n) < 0) {} }
}
static void if_defect(const char *what) {
  if_line("D", if_fn_, if_par_, what, 0);
  fprintf(stderr, "IF_HARNESS_DEFECT %s(%s): %s\n", if_fn_, if_par_, what);
  _exit(97);
}
static void if_addr(const void *p, size_t n, const char *what) {
#ifdef IF_ASAN
  if (n && __asan_region_is_poisoned((void *)p, n)) if_defect(what);
#else
  (void)p; (void)n; (void)what;
#endif
}
/* a walked struct or its string: not fatal, the tree may have been returned by the library itself */
static int if_soft(const void *p, size_t n, const char *what) {
#ifdef IF_ASAN
  if (n && __asan_region_is_poisoned((void *)p, n)) { if_line("W", if_fn_, if_par_, what, 0); return 1; }
#else
  (void)p; (void)n; (void)what;
#endif
  return 0;
}
static uint64_t if_fnv(uint64_t h, const void *p, size_t n) {
  const unsigned char *b = (const unsigned char *)p;
  for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 0x100000001b3ULL; }
  return h;
}
#define IF_SEED 0xcbf29ce484222325ULL
static uint64_t if_bytes(const void *p, size_t n) { return if_fnv(if_fnv(IF_SEED, &n, sizeof n), p, n); }
struct if_ctx { uint64_t h; unsigned nodes; };
static void if_mix(struct if_ctx *c, uint64_t v) { c->h = if_fnv(c->h, &v, sizeof v); }
#define IF_SEEN 16384
static uint64_t if_seen_[IF_SEEN]; static unsigned if_nseen_;
/* one F line per distinct (field, value) of this process */
static void if_field(struct if_ctx *c, const char *sf, const char *kind, uint64_t v) {
  if_mix(c, v);
  uint64_t k = if_fnv(if_fnv(IF_SEED, sf, strlen(sf)), &v, sizeof v) | 1;
  for (unsigned i = (unsigned)(k % IF_SEEN), n = 0; n < IF_SEEN; i = (i + 1) % IF_SEEN, n++) {
    if (if_seen_[i] == k) return;
    if (!if_seen_[i]) { if (if_nseen_ >= IF_SEEN * 3 / 4) return; if_seen_[i] = k; if_nseen_++; if_line("F", sf, "", kind, v); return; }
  }
}
static void if_param(const char *par, const char *kind, uint64_t v) { if_line("P", if_fn_, par, kind, v); }
static void if_call(const char *fn) { if_fn_ = fn; if_par_ = ""; if_line("C", fn, "", "", 0); }
'''


def norm(t):
    """Desugared type without the parameter's own top-level qualifiers."""
    t = t.strip()
    while True:
        m = re.match(r'^(.*\*)\s*(const|restrict|volatile|__restrict)$', t)
        if not m: break
        t = m.group(1).strip()
    return t


def pointee(t):
    t = norm(t)
    if not t.endswith('*') or '(*)' in t: return None
    return re.sub(r'\b(const|volatile)\b', '', t[:-1]).strip()


ANON = set()   # api.json anon_records, set by gen()


def classify(t, structs):
    """-> (kind, struct name or None): fn, structptr, byteptr, ptr, float, structval, scalar."""
    n = norm(t)
    if '(*)' in n: return 'fn', None
    p = pointee(t)
    if p is not None:
        m = re.match(r'^(?:struct|union)\s+(\w+)$', p)
        if m and m.group(1) in structs: return 'structptr', m.group(1)
        if p in ('void', 'char', 'unsigned char', 'signed char'): return 'byteptr', None
        return 'ptr', None
    b = re.sub(r'\b(const|volatile)\b', '', n).strip()
    m = re.match(r'^(?:struct|union)\s+(\w+)$', b)
    if m: return 'structval', (m.group(1) if m.group(1) in structs else None)
    if re.match(r'^(?:struct|union)\b', b): return 'structval', None   # an unnamed struct / union member
    if b in ANON: return 'structval', None   # typedef of an unnamed struct / union, by value
    if '[' in b: return 'array', None
    if b in FLOATS: return 'float', None
    return 'scalar', None


def decl(t, name):
    """C declarator for a parameter of written type *t*."""
    if '(*)' in t: return t.replace('(*)', '(*%s)' % name, 1)
    m = re.match(r'^(.*?)(\[.*\])$', t)
    return '%s %s%s' % (m.group(1), name, m.group(2)) if m else '%s %s' % (t, name)


def gen(short):
    cfg, api = inventory.load_cfg(short), inventory.load_api(short)
    an = cfg.get('annotations', {})
    structs = {s['name']: s for s in api['structs']}
    ANON.clear(); ANON.update(api.get('anon_records') or [])
    sf = an.get('struct_fields', {})
    o = ['/* generated by gen_wrap.py for %s: do not edit */' % cfg['app'], '#ifndef IF_API_LOG_H', '#define IF_API_LOG_H']
    o.append('#include <stddef.h>')   # some headers use size_t without including it
    o += ['#include "%s"' % h for h in cfg['headers']]
    o.append(PRELUDE)
    for s in structs.values():
        o.append('static void if_walk_%s(const %s %s *p, struct if_ctx *c);' % (s['name'], s.get('kind', 'struct'), s['name']))
    for s in structs.values():
        sn = s['name']
        o.append('static void if_walk_%s(const %s %s *p, struct if_ctx *c) {' % (sn, s.get('kind', 'struct'), sn))
        o.append('  if (!p) { if_mix(c, IF_NULL); return; }')
        o.append('  if (c->nodes++ >= IF_MAX_NODES) { if_mix(c, 0x7472756e63ULL); return; }')
        o.append('  if (if_soft(p, sizeof *p, "struct %s is not addressable")) { if_mix(c, 0x626164ULL); return; }' % sn)
        for f in s['fields']:
            fn, key = f['name'], '%s.%s' % (sn, f['name'])
            if f['desugared'].rstrip().endswith('[]'): continue      # flexible array member (sdshdr.buf): no size to hash
            kind, target = classify(f['desugared'], structs)
            a = sf.get(key, {})
            if 'len' in a:
                o.append('  if (p->%s) { if (if_soft(p->%s, p->%s, "%s is not addressable for %s bytes")) if_mix(c, 0x626164ULL); else if_field(c, "%s", "bytes", if_bytes(p->%s, p->%s)); }'
                         % (fn, fn, a['len'], key, a['len'], key, fn, a['len']))
                o.append('  else if_field(c, "%s", "null", IF_NULL);' % key)
            elif 'tag' in a:
                o.append('  if (!p->%s) if_field(c, "%s", "null", IF_NULL);' % (fn, key))
                o.append('  else { if_field(c, "%s", "ptr", 1); switch ((long long)p->%s) {' % (key, a['tag']))
                for const, tgt in a['cases'].items():
                    o.append('    case %s: if_walk_%s((const %s %s *)p->%s, c); break;' % (const, tgt, structs[tgt].get('kind', 'struct'), tgt, fn))
                o.append('    default: break; } }')
            elif kind == 'structptr':
                o.append('  if_field(c, "%s", p->%s ? "ptr" : "null", p->%s ? 1 : IF_NULL); if (p->%s) if_walk_%s(p->%s, c);' % (key, fn, fn, fn, target, fn))
            elif kind == 'structval' and target:
                o.append('  if_walk_%s(&p->%s, c);' % (target, fn))
            elif kind in ('fn', 'byteptr', 'ptr'):
                o.append('  if_field(c, "%s", p->%s ? "ptr" : "null", p->%s ? 1 : IF_NULL);' % (key, fn, fn))
            elif kind in ('float', 'structval', 'array'):
                o.append('  if_field(c, "%s", "bytes", if_bytes(&p->%s, sizeof p->%s));' % (key, fn, fn))
            else:
                o.append('  if_field(c, "%s", "scalar", (uint64_t)p->%s);' % (key, fn))
        o.append('}')
    skipped = []; nullable = an.get('nullable')
    for f in api['functions']:
        if f['variadic']: skipped.append(f['name']); continue
        fname = f['name']
        buf = an.get('buffers', {}).get(fname, {}); cstr = an.get('cstrings', {}).get(fname, []); outp = an.get('out', {}).get(fname, [])
        ps = f['params']
        o.append('static %s if_w_%s(%s) {' % (f['ret'], fname, ', '.join(decl(p['type'], p['name']) for p in ps) or 'void'))
        o.append('  if_call("%s");' % fname)
        for p in ps:
            n = p['name']; kind, target = classify(p['desugared'], structs)
            o.append('  if_par_ = "%s";' % n)
            if nullable is not None and kind in ('fn', 'byteptr', 'ptr', 'structptr') and n not in nullable.get(fname, []):
                o.append('  if (!%s) if_defect("NULL where the header does not say NULL is accepted");' % n)
            if n in buf:
                o.append('  if (%s) { if_addr(%s, %s, "buffer is not addressable for %s bytes"); if_param("%s", "bytes", if_bytes(%s, %s)); }'
                         % (n, n, buf[n], buf[n], n, n, buf[n]))
                o.append('  else if_param("%s", "null", IF_NULL);' % n)
            elif n in cstr:
                o.append('  if (%s) if_param("%s", "bytes", if_bytes(%s, strlen((const char *)%s))); else if_param("%s", "null", IF_NULL);' % (n, n, n, n, n))
            elif kind == 'fn' or n in outp or kind in ('byteptr', 'ptr'):
                if n in outp:
                    sz = 'sizeof *%s' % n if pointee(p['desugared']) != 'void' else '1'
                    o.append('  if (%s) if_addr(%s, %s, "out parameter is not addressable");' % (n, n, sz))
                o.append('  if_param("%s", %s ? "ptr" : "null", %s ? 1 : IF_NULL);' % (n, n, n))
            elif kind == 'structptr':
                o.append('  { struct if_ctx c = {IF_SEED, 0}; if_walk_%s(%s, &c); if_param("%s", %s ? "tree" : "null", c.h); }' % (target, n, n, n))
            elif kind == 'structval' and target:
                o.append('  { struct if_ctx c = {IF_SEED, 0}; if_walk_%s(&%s, &c); if_param("%s", "tree", c.h); }' % (target, n, n))
            elif kind in ('float', 'structval', 'array'):
                o.append('  if_param("%s", "bytes", if_bytes(&%s, sizeof %s));' % (n, n, n))
            else:
                o.append('  if_param("%s", "scalar", (uint64_t)%s);' % (n, n))
        call = '%s(%s)' % (fname, ', '.join(p['name'] for p in ps))
        o.append('  if_par_ = "";')
        o.append('  %s%s;' % ('' if f['ret'] == 'void' else 'return ', call))
        o.append('}')
    for f in api['functions']:
        if not f['variadic']: o.append('#define %s(...) if_w_%s(__VA_ARGS__)' % (f['name'], f['name']))
    if skipped: o.append('/* not wrapped (variadic): %s */' % ', '.join(skipped))
    o.append('#endif')
    return '\n'.join(o) + '\n'


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('short'); ap.add_argument('-o', required=True)
    A = ap.parse_args()
    open(A.o, 'w').write(gen(A.short)); print('wrote', A.o)
