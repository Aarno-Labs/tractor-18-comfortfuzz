#!/usr/bin/env python3
"""diode_join.py <app> [--variant V] [--rebuild] [--validate]
Identity-based join from DIODE (coverage driver) outcome records to llvm-cov branch directions in the review key.

Why: an outcome's (line, col) is the debug location of the branch *operator*, llvm-cov's is the start of the
*condition* (experiments/coverage_driver/column_mismatch.md); a line/column join picks the wrong half of `a && b` and
merges macro instances. Nothing positional takes part here. Per variant, from the bitcode DFSan dumped for that build
(/code/work/param/<variant>/apps/<full>/default/bytecode/<module id>):

    outcome inst (64-bit dfsan id)  ->  !dfsan.id on a br / switch / select            (id_join.IRIndex)
        ->  successor block that is single-predecessor and holds a @__profc counter    (br, switch)
            or the counter the select's condition is added to                          (select)
        ->  branch region of the same function's __covrec whose true or false side is exactly that counter
        ->  llvm-cov site (function, file, line, col, eline, ecol, per-function ordinal)
        ->  review key (file basename, line, col, ord, dir, function)

The coverage mapping is decoded from the __covrec_* / __llvm_coverage_mapping constants of the same bitcode module,
so ids, counters and regions are all from one build; the region list is checked against `llvm-cov export` of the
variant's binary (stats 'regions_not_in_export'). ord is the ordinal of the site among identical file:line:col over
the whole basis-A inventory, exactly as verdict_audit.coverage() / explain_untaken.py compute it.

Direction: an outcome's `direction` is the truth of the IR branch condition (or the switch case value, None =
default). The IR edge taken for that value leads to a counter block; the region side (true/false) that *is* that
counter gives T/F, the other IR value gives the other side. `if (!x)` and the `||` right operand, whose counter
sits on the IR-false edge, therefore come out right without any rule about operators. For a switch only the case
that was taken is known, so a case value maps to T of that case's region and nothing maps to F.

Keys and portability: inst ids are build-specific (module id + instruction id), the review key is portable across
variants while the library source is unchanged; the function name in the key is the guard, compare all six fields.

API
  build_map(variant, full)        inst id -> [ {file,line,col,ord,function,kind,dirs:{'true'|'false'|'<case>'|'default':
                                  'T'|'F'}, true_dir (br/select only)} ]; cached in cache/diode_join/<variant>__<full>.json
                                  (invalidated by bitcode / binary mtime+size). why_unmapped(variant, full) gives
                                  inst id -> reason for every IR decision without an entry.
  load_outcomes(full, variants)   review key tuple -> {'solved': [...], 'unsat': [...], 'join': 'id'}; only id-joined
                                  records, unmapped ones are counted in stats(full), never guessed from line/col.
  evidence(rec)                   {'status': solved|mixed|corroborated|unsat_no_reason|none, 'blocking', 'n_unsat_seeds',
                                  'detail'} (+ n_shadowed_seeds, partial_blocking on unsat statuses); mixed = solved and unsat records both present (an input exists: treat as
                                  solved); corroborated = no solved record, and over the unsat seeds of the outcome
                                  files that carry shadow pins at all (older files cannot
                                  name a pin and only add to n_unsat_seeds) every seed has a pin and one blocking ppt
                                  is named by all of them. shadow_evidence.summary's looser "n/m unsat seeds" is
                                  unsat_no_reason here, with the most named ppt in 'detail'.
  stats(full, variants)           per variant: outcomes, mapped, unmapped + reason buckets.

Caveats
  * A region whose two sides are both counter expressions has no counter of its own. The implicit default of a
    switch is still tied to its switch (false side = sum of that switch's case counters); a do-while condition is
    not and stays unmapped (no_counter_region), as does the branch on the value of a whole `a && b` used as a loop
    condition (it has no llvm-cov region; its operands do and are mapped). A one-case switch without default too.
  * Decisions in the harness file are not in the inventory (not_in_inventory); constant-folded conditions have no
    region. A ternary counted by a select maps only when its block holds exactly one select (bucket select).
  * Outcomes other than solved / unsat (pending, timeout, diverged, error) are ignored.
  * A 'solved' record says the solver produced an input for the flip, not that the replay took the direction.
"""
import collections, csv, functools, glob, hashlib, json, os, re, subprocess, sys, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import inventory, shadow_evidence
from experiments.coverage_driver import id_join as J
from util.paths import LLVM_BIN as LLVM, WORK_DIR  # noqa: E402
AP = WORK_DIR + '/arms_param'; PARAM = WORK_DIR + '/param'
CACHE = f'{WORK_DIR}/cache/diode_join'
CLOSED = ('dead', 'infeasible', 'fault_only', 'internal_only')
REASONS = ('no_bitcode', 'id_not_in_ir', 'no_counter_region', 'ambiguous_counter', 'not_in_inventory', 'switch_case', 'select', 'direction_unresolved')
MASK = (1 << 64) - 1
VERSION = 4                      # bump to invalidate cached maps when the resolution rules change

def full_name(app):
    return app if app.startswith('tractor-') else f'tractor-{app}_flipper_test'

def paths(variant, full):
    d = f'{PARAM}/{variant}/apps/{full}/default'
    return f'{d}/bytecode', f'{d}/install/bin/{full}'

# ---- coverage mapping decoded from the bitcode ------------------------------------------------------------------
def _cbytes(s):
    """bytes of an .ll c"..." constant (\\XX and \\\\ escapes, everything else literal)."""
    return re.sub(rb'\\(\\|[0-9A-Fa-f]{2})', lambda m: b'\\' if m.group(1) == b'\\' else bytes([int(m.group(1), 16)]), s.encode('latin-1'))

def _leb(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1; v |= (c & 0x7f) << s; s += 7
        if not c & 0x80: return v, i

def _filenames(b):
    n, i = _leb(b, 0); ulen, i = _leb(b, i); clen, i = _leb(b, i)
    raw = zlib.decompress(b[i:i + clen]) if clen else b[i:i + ulen]
    out = []; i = 0
    for _ in range(n):
        ln, i = _leb(raw, i); out.append(raw[i:i + ln].decode('utf-8', 'replace')); i += ln
    return out

def _ctr(v, exprs):
    """An encoded counter: bare counter index, 'zero', or for an expression its linear form ((counter, coeff), ...)."""
    def lin(v, sign, acc, depth=0):
        if v & 3 == 1: acc[v >> 2] += sign
        elif v & 3 >= 2 and depth < 200:
            l, r = exprs[v >> 2]; lin(l, sign, acc, depth + 1); lin(r, sign if v & 3 == 3 else -sign, acc, depth + 1)
        return acc
    if v == 0: return 'zero'
    if v & 3 == 1: return v >> 2
    return tuple(sorted((c, n) for c, n in lin(v, 1, collections.Counter()).items() if n))

def _branch_regions(b, names):
    """[(file name, ls, cs, le, ce, true counter, false counter)] in on-disk order (= llvm-cov export order);
    a counter is a bare index, 'zero', or the linear form of its expression."""
    nf, i = _leb(b, 0); files = []
    for _ in range(nf):
        x, i = _leb(b, i); files.append(names[x])
    ne, i = _leb(b, i); exprs = []
    for _ in range(ne):
        l, i = _leb(b, i); r, i = _leb(b, i); exprs.append((l, r))
    out = []
    for fid in range(nf):
        nr, i = _leb(b, i); line = 0
        for _ in range(nr):
            e, i = _leb(b, i); br = None
            if (e & 3) == 0 and e and not (e & 4):               # pseudo counter that is not an expansion: region kind
                kind = e >> 3
                if kind in (4, 6):                               # Branch, MCDCBranch
                    c1, i = _leb(b, i); c2, i = _leb(b, i); br = (_ctr(c1, exprs), _ctr(c2, exprs))
                    if kind == 6:
                        for _ in range(3): _, i = _leb(b, i)
                elif kind == 5:                                  # MCDCDecision
                    for _ in range(2): _, i = _leb(b, i)
            dl, i = _leb(b, i); cs, i = _leb(b, i); nl, i = _leb(b, i); ce, i = _leb(b, i)
            line += dl
            if br: out.append((files[fid], line, cs, line + nl, ce & 0x7fffffff, br[0], br[1]))
    return out

_COVREC = re.compile(r'^@__covrec_\w+ = .*?<\{ i64 (-?\d+), i32 \d+, i64 -?\d+, i64 -?\d+, \[\d+ x i8\] c"(.*)" \}>')
_COVMAP = re.compile(r'^@__llvm_coverage_mapping = .*?\[\d+ x i8\] c"(.*)" \}')
_PROFD = re.compile(r'^@__profd_([\w.$]+) = .*?\{ i64 (-?\d+),')
_PROFC = re.compile(r'@__profc_([\w.$]+)')

def _module(path):
    """(IRIndex, {IR function: [branch region tuples]}) for one dumped bitcode module."""
    ll = subprocess.run([f'{LLVM}/llvm-dis', '-o', '-', path], check=True, stdout=subprocess.PIPE).stdout.decode('latin-1')
    ir = J.IRIndex.from_ll(ll, int(os.path.basename(path)))
    names = []; recs = {}; profd = {}; fn_profc = {}; func = None
    for line in ll.split('\n'):
        if line.startswith('@'):
            m = _COVREC.match(line)
            if m: recs[int(m.group(1)) & MASK] = m.group(2); continue
            m = _COVMAP.match(line)
            if m: names = _filenames(_cbytes(m.group(1))); continue
            m = _PROFD.match(line)
            if m: profd[m.group(1)] = int(m.group(2)) & MASK
            continue
        m = J._DEFINE.match(line)
        if m: func = m.group(1)[:-6] if m.group(1).endswith('.dfsan') else m.group(1); continue
        if func and func not in fn_profc and 'pgocount' in line:
            m = _PROFC.search(line)
            if m: fn_profc[func] = m.group(1)
    regions = {}
    for fn, pc in fn_profc.items():
        data = recs.get(profd.get(pc))
        if data is not None: regions[fn] = _branch_regions(_cbytes(data), names)
    return ir, regions

# ---- inventory: llvm-cov site -> review ordinal -------------------------------------------------------------------
def _empty_profdata():
    p = f'{CACHE}/empty.profdata'
    if not os.path.exists(p):
        os.makedirs(CACHE, exist_ok=True); open(f'{CACHE}/empty.proftext', 'w').close()
        subprocess.run([f'{LLVM}/llvm-profdata', 'merge', f'{CACHE}/empty.proftext', '-o', p], check=True)
    return p

def review_ords(dirs):
    """(function, file, line, col, eline, ecol, per-function ord) -> review ord, as verdict_audit.coverage()."""
    seen = collections.Counter(); so = {}; out = {}
    for x in dirs:
        if x['side'] == 0:
            k = (x['file'], x['line'], x['col']); so[(k, x['func'], x['ord'])] = seen[k]; seen[k] += 1
    for x in dirs:
        out[(x['func'], x['file'], x['line'], x['col'], x['eline'], x['ecol'], x['ord'])] = so[((x['file'], x['line'], x['col']), x['func'], x['ord'])]
    return out

# ---- the map ----------------------------------------------------------------------------------------------------
def _stamp(variant, full):
    bc, binary = paths(variant, full)
    mods = sorted(f for f in os.listdir(bc) if f.isdigit()) if os.path.isdir(bc) else []
    st = [['rules', VERSION, 0]] + [[m, os.path.getmtime(f'{bc}/{m}'), os.path.getsize(f'{bc}/{m}')] for m in mods]
    if os.path.exists(binary): st.append(['bin', os.path.getmtime(binary), os.path.getsize(binary)])
    return st, mods

def _dkey(d):
    return 'true' if d is True else 'false' if d is False else 'default' if d is None else str(d)

def _build(variant, full):
    bc, binary = paths(variant, full); stamp, mods = _stamp(variant, full)
    out = {'stamp': stamp, 'variant': variant, 'full': full, 'map': {}, 'why': {}, 'build': collections.Counter()}
    if not mods or not os.path.exists(binary):
        out['missing'] = 'no bitcode under ' + bc if not mods else 'no binary ' + binary; return out
    dirs, _ = inventory.inventory(binary, _empty_profdata(), full)
    rord = review_ords(dirs); st = out['build']; st['inventory_sites'] = len(rord); hit = set()
    for mod in mods:
        ir, regions = _module(f'{bc}/{mod}')
        byctr = collections.defaultdict(list)                    # (function, counter) -> [(site, side)]
        nobare = collections.defaultdict(list)                   # function -> [(site, false-side linear form)]
        for fn, regs in regions.items():
            seen = collections.Counter()
            for (fname, ls, cs, le, ce, ct, cf) in regs:
                if ct == 'zero' and cf == 'zero': st['regions_folded'] += 1; continue      # llvm-cov drops these
                site5 = (os.path.basename(fname), ls, cs, le, ce); o = seen[site5]; seen[site5] += 1
                st['regions'] += 1; site = (fn,) + site5 + (o,)
                if site not in rord: st['regions_not_in_export'] += 1
                bare = [(c, s) for s, c in enumerate((ct, cf)) if isinstance(c, int)]
                if not bare: st['regions_no_own_counter'] += 1; nobare[fn].append((site, cf))
                for c, s in bare: byctr[(fn, c)].append((site, s))
        blockctr = collections.defaultdict(list); selctr = {}
        for (fn, idx), cs in ir.counters.items():
            if cs.select_backed:
                if cs.select_id is not None: selctr[cs.select_id] = (fn, idx)
            else: blockctr[(fn, cs.block)].append(idx)
        # claims: (decision, region site, outcome key, side of the region that is the counter on that edge)
        claims = collections.defaultdict(list)
        for did, d in ir.decisions.items():
            if d.kind == 'select':
                claims[did] += [(site, 'true', s) for site, s in byctr.get(selctr.get(did), ())]
                continue
            for blk, val in d.successors.items():
                if ir.preds.get((d.func, blk)) != [d.block]: continue              # counter must count this edge only
                for idx in blockctr.get((d.func, blk), ()):
                    claims[did] += [(site, _dkey(val), s) for site, s in byctr.get((d.func, idx), ())
                                    if s == 0 or d.kind != 'switch']
        # A counter can also show up as a bare side of a region it does not belong to: clang simplifies a loop's exit
        # count (parent + backedge - body) to the parent's counter, so `if (x) { for (..; c; ..) .. }` gives c's region
        # the false side #then. Counters are allocated on the true side (if/loop/?:/&& operands/case) except for `||`
        # operands, so true-side claims win; a false-side claim stands only when neither its region nor its decision
        # has a true-side one. One decision per region and one region per br/select edge (a one-case switch is emitted
        # as a br whose two edges are the case and the default region), anything else is dropped as ambiguous.
        owner = {}; taken = collections.defaultdict(dict)                          # region -> decision, decision -> {site: [(key, side)]}
        for tier in (0, 1):
            cand = collections.defaultdict(set); per = collections.defaultdict(set)
            for did, cl in claims.items():
                if tier == 1 and did in taken: continue
                for site, key, s in cl:
                    if s == tier and site not in owner: cand[site].add(did); per[(did, key)].add(site)
            for site, ds in cand.items():
                did = next(iter(ds)); keys = {key for x, key, s in claims[did] if x == site and s == tier}
                if len(ds) > 1 or (ir.decisions[did].kind != 'switch' and any(len(per[(did, k)]) > 1 for k in keys)): st['claims_ambiguous'] += 1; continue
                owner[site] = did
                taken[did][site] = [(key, s) for x, key, s in claims[did] if x == site and s == tier]
        # A switch without a default label: llvm-cov still has a branch region at the switch condition, true =
        # parent - sum(case counters), false = sum(case counters). It has no counter of its own, so it is tied to
        # the switch whose case counters are exactly that sum; default taken = T, any case taken = F.
        for did, d in ir.decisions.items():
            if d.kind != 'switch' or any(key == 'default' for ks in taken.get(did, {}).values() for key, _ in ks): continue
            cs = [(blockctr.get((d.func, blk), []), ir.preds.get((d.func, blk)) == [d.block]) for blk, val in d.successors.items() if val is not None]
            if not cs or any(len(c) != 1 or not single for c, single in cs): continue
            form = tuple(sorted((c[0], 1) for c, _ in cs))
            m = [site for site, cf in nobare.get(d.func, ()) if cf == form and site not in owner]
            if len(m) == 1:
                owner[m[0]] = did; st['implicit_default_regions'] += 1
                taken[did][m[0]] = [('default', 0)] + [(_dkey(val), 1) for val in d.successors.values() if val is not None]
        st['claims_alias_dropped'] += sum(1 for did, cl in claims.items() for site, _, _ in cl if owner.get(site) != did)
        for did, d in ir.decisions.items():
            ent = []; why = {'select': 'select', 'switch': 'switch_case'}.get(d.kind, 'no_counter_region')
            if claims.get(did) and did not in taken: why = 'ambiguous_counter'
            for site, ks in taken.get(did, {}).items():
                if site not in rord: why = 'not_in_inventory'; continue
                e = {'file': site[1], 'line': site[2], 'col': site[3], 'ord': rord[site], 'function': site[0], 'kind': d.kind, 'dirs': {}}
                for key, s in ks:
                    e['dirs'][key] = 'TF'[s]
                    if d.kind != 'switch': e['dirs'][_dkey(key != 'true')] = 'TF'[1 - s]
                if d.kind != 'switch': e['true_dir'] = e['dirs']['true']
                ent.append(e); hit.add(site)
            if ent: out['map'][str(did)] = ent; st['decisions_mapped'] += 1
            else: out['why'][str(did)] = why; st['decisions_unmapped_' + why] += 1
    st['inventory_sites_reached'] = len(hit); out['build'] = dict(st)
    return out

@functools.lru_cache(maxsize=None)
def _load(variant, full, rebuild=False):
    p = f'{CACHE}/{variant}__{full}.json'; stamp, _ = _stamp(variant, full)
    if not rebuild and os.path.exists(p):
        try:
            c = json.load(open(p))
            if c.get('stamp') == stamp: return c
        except Exception: pass
    c = _build(variant, full); os.makedirs(CACHE, exist_ok=True)
    tmp = f'{p}.{os.getpid()}.tmp'; json.dump(c, open(tmp, 'w')); os.replace(tmp, p)
    return json.load(open(p))

def build_map(variant, full, rebuild=False):
    """inst id (int) -> list of region entries (see module docstring)."""
    return {int(k): v for k, v in _load(variant, full_name(full), rebuild)['map'].items()}

def why_unmapped(variant, full):
    """inst id (int) -> reason, for IR decisions that reach no inventory region; {} + 'missing' note when no bitcode."""
    return {int(k): v for k, v in _load(variant, full_name(full))['why'].items()}

def build_stats(variant, full):
    c = _load(variant, full_name(full)); return dict(c.get('build', {}), **({'missing': c['missing']} if c.get('missing') else {}))

# ---- outcomes ---------------------------------------------------------------------------------------------------
def outcome_files(variant, full):
    return sorted(glob.glob(f'{AP}/{variant}/{full}/*/solver_outcomes.json') + glob.glob(f'{AP}/{variant}/{full}/*/*/solver_outcomes.json'))

def outcome_variants(full):
    return sorted(v for v in os.listdir(AP) if outcome_files(v, full))

def resolve(variant, full, inst, direction):
    """[(review key, entry)] for one outcome, or (None, reason)."""
    c = _load(variant, full)
    if c.get('missing'): return None, 'no_bitcode'
    ents = c['map'].get(str(inst))
    if not ents: return None, c['why'].get(str(inst), 'id_not_in_ir')
    out = [((e['file'], e['line'], e['col'], e['ord'], e['dirs'][_dkey(direction)], e['function']), e)
           for e in ents if _dkey(direction) in e['dirs']]
    return (out, '') if out else (None, 'switch_case' if ents[0]['kind'] == 'switch' else 'direction_unresolved')

@functools.lru_cache(maxsize=None)
def _scan(full, variants):
    recs = {}; st = {}
    for v in variants or outcome_variants(full):
        s = st[v] = {'files': 0, 'outcomes': 0, 'mapped': 0, 'unmapped': 0, 'reasons': collections.Counter(), 'skipped_other_outcome': 0}
        for p in outcome_files(v, full):
            try: d = json.load(open(p))
            except Exception: continue
            s['files'] += 1; arm = os.path.relpath(os.path.dirname(p), f'{AP}/{v}/{full}')
            capable = any(o.get('shadowed_by') for o in d.get('outcomes', []))     # driver new enough to name shadowing pins
            for o in d.get('outcomes', []):
                if o['outcome'] not in ('solved', 'unsat'): s['skipped_other_outcome'] += 1; continue
                s['outcomes'] += 1
                keys, why = resolve(v, full, o.get('inst'), o['direction'])
                if not keys: s['unmapped'] += 1; s['reasons'][why] += 1; continue
                s['mapped'] += 1
                sh = o.get('shadowed_by') or {}; seeds = sorted(set(o.get('unsat_from') or []) | set(sh))
                for k, _ in keys:
                    r = recs.setdefault(k, {'solved': [], 'unsat': [], 'join': 'id'})
                    base = {'variant': v, 'arm': arm, 'outcomes_file': p, 'inst': o['inst'], 'driver_line': o['line'], 'driver_col': o['col']}
                    if o['outcome'] == 'solved': r['solved'].append(dict(base, unsat_seeds_before=len(seeds)))
                    else: r['unsat'].append(dict(base, seeds=seeds, shadow=sh, shadow_capable=capable))
        s['reasons'] = dict(s['reasons'])
    return recs, st

def load_outcomes(full, variants=None):
    """review key (file, line, col, ord, dir, function) -> {'solved': [...], 'unsat': [...], 'join': 'id'}."""
    return _scan(full_name(full), tuple(variants) if variants else None)[0]

def stats(full, variants=None):
    """{variant: {files, outcomes, mapped, unmapped, reasons: {bucket: n}, skipped_other_outcome}} (solved + unsat only)."""
    return _scan(full_name(full), tuple(variants) if variants else None)[1]

def blocking_site(variant, full, pin):
    """Review site 'file:line:col#ord' of a shadow pin (its guid is a dfsan id of the same build), or ''."""
    try: ents = _load(variant, full_name(full))['map'].get(str(int(pin.get('guid'))))
    except (TypeError, ValueError): ents = None
    return ' '.join(sorted(f"{e['file']}:{e['line']}:{e['col']}#{e['ord']}" for e in ents)) if ents else ''

def evidence(rec):
    """Status of one load_outcomes() record (None -> 'none'). Seeds are pooled over every unsat record of the key."""
    if not rec or not (rec['solved'] or rec['unsat']):
        return {'status': 'none', 'blocking': '', 'n_unsat_seeds': 0, 'detail': 'no id-joined outcome'}
    seeds = {}; allseeds = set(); judged = set()
    for u in rec['unsat']:
        allseeds.update(u['seeds'])
        if u.get('shadow_capable', bool(u['shadow'])): judged.update(u['seeds'])
        for s, pins in u['shadow'].items(): seeds.setdefault(s, set()).update(p['ppt'].split('/')[-1] for p in pins)
    n = len(allseeds); where = sorted({f"{x['variant']}/{x['arm']}" for x in rec['solved'] + rec['unsat']})
    if rec['solved']:
        sv = sorted({f"{x['variant']}/{x['arm']}" for x in rec['solved']})
        return {'status': 'mixed' if rec['unsat'] else 'solved', 'blocking': '', 'n_unsat_seeds': n,
                'detail': f"solved in {' '.join(sv)}" + (f'; unsat from {n} seeds elsewhere' if rec['unsat'] else '')}
    cnt = collections.Counter(p for ps in seeds.values() for p in ps)
    common = set.intersection(*seeds.values()) if judged and set(seeds) == judged else set()
    old = f', {n - len(judged)} more from drivers without shadow output' if n > len(judged) else ''
    if common:
        b = max(sorted(common), key=lambda p: cnt[p])
        pins = [p for u in rec['unsat'] for ps in u['shadow'].values() for p in ps if p['ppt'].split('/')[-1] == b]
        kind = 'same test' if all(p.get('equivalent') for p in pins) else 'same bytes' if all(p.get('same_bytes') for p in pins) else 'other bytes'
        return {'status': 'corroborated', 'blocking': b, 'n_unsat_seeds': n, 'n_shadowed_seeds': len(seeds), 'partial_blocking': b,
                'detail': f"shadowed by {b} (all {len(judged)} unsat seeds, {kind}{old}) in {' '.join(where)}"}
    top = cnt.most_common(1); part = sorted(set.intersection(*seeds.values())) if seeds else []
    return {'status': 'unsat_no_reason', 'blocking': '', 'n_unsat_seeds': n, 'n_shadowed_seeds': len(seeds),
            'partial_blocking': max(part, key=lambda p: cnt[p]) if part else '',     # named by every seed that has a pin
            'detail': f"unsat from {n} seeds, {len(seeds)}/{len(judged)} with a shadow" + (f", most named {top[0][0]} ({top[0][1]})" if top else '') + f"{old} in {' '.join(where)}"}

# ---- old line/col join, for comparison ----------------------------------------------------------------------------
def old_status(evs, file, line, col, d):
    """solved / corroborated / unsat_no_reason / none under shadow_evidence.lookup, over {variant: ev}."""
    solved = unsat = False; shadow = ''
    for ev in evs.values():
        e = shadow_evidence.lookup(ev, file, line, col, d)
        if not e: continue
        solved |= e['solved']
        if e['unsat_seeds']: unsat = True; shadow = shadow or shadow_evidence.summary(e)
    return 'solved' if solved else 'corroborated' if shadow else 'unsat_no_reason' if unsat else 'none'

def verdict_files(full):
    return sorted(glob.glob(f'{AP}/*/{full}/harness/untaken_verdicts_final.csv'))

def compare_closed(full, vfiles=None, variants=None, show=True):
    """Closed rows of each verdict file: id-join status next to the old line/col status. Returns the row dicts."""
    recs = load_outcomes(full, variants)
    evs = {v: shadow_evidence.load(v, full) for v in (variants or outcome_variants(full))}
    rows = []
    for vf in vfiles or verdict_files(full):
        variant = vf.split('/')[4]; cross = collections.Counter(); n = 0
        for r in csv.DictReader(open(vf)):
            if r.get('class') not in CLOSED or r['dir'] not in ('T', 'F'): continue
            n += 1; k = (r['file'], int(r['line']), int(r['col']), int(r['ord']), r['dir'], r['function'])
            ev = evidence(recs.get(k)); old = old_status(evs, r['file'], int(r['line']), int(r['col']), r['dir'])
            cross[(old, ev['status'])] += 1; cross['any_shadow'] += bool(ev.get('n_shadowed_seeds')); cross['partial'] += bool(ev.get('partial_blocking'))
            rows.append({'verdict_variant': variant, 'file': k[0], 'line': k[1], 'col': k[2], 'ord': k[3], 'dir': k[4], 'function': k[5],
                         'class': r['class'], 'old': old, 'id': ev['status'], 'blocking': ev['blocking'],
                         'partial_blocking': ev.get('partial_blocking', ''), 'detail': ev['detail']})
        if not show: continue
        cols = ('solved', 'mixed', 'corroborated', 'unsat_no_reason', 'none')
        print(f'\n{variant}/untaken_verdicts_final.csv: {n} closed rows   (rows: old line/col join, columns: id join)')
        print(f"  {'old \\ id':18s}" + ''.join(f'{c:>16s}' for c in cols) + f"{'total':>8s}")
        for o in ('solved', 'corroborated', 'unsat_no_reason', 'none'):
            print(f'  {o:18s}' + ''.join(f'{cross[(o, c)]:16d}' for c in cols) + f'{sum(cross[(o, c)] for c in cols):8d}')
        print(f"  {'total':18s}" + ''.join(f'{sum(cross[(o, c)] for o in cols):16d}' for c in cols))
        print(f"  id join, unsat rows by shadow strength: all seeds one ppt {sum(cross[(o, 'corroborated')] for o in cols)}, "
              f"every seed that has a pin names one ppt {cross['partial']}, any pin at all (what the old 'corroborated' meant) {cross['any_shadow']}")
        for x in rows:
            if x['verdict_variant'] == variant and x['old'] != x['id']:
                print(f"    changed {x['file']}:{x['line']}:{x['col']}#{x['ord']} {x['dir']} {x['function']} [{x['class']}] {x['old']} -> {x['id']}: {x['detail']}")
    return rows

# ---- validation: solved directions should be covered by the arm's replay ------------------------------------------
def _covered(variant, full, pd):
    _, binary = paths(variant, full); dirs, _ = inventory.inventory(binary, pd, full); ro = review_ords(dirs)
    cov = {}; perline = collections.defaultdict(set)
    for x in dirs:
        o = ro[(x['func'], x['file'], x['line'], x['col'], x['eline'], x['ecol'], x['ord'])]
        k = (x['file'], x['line'], x['col'], o, 'TF'[x['side']], x['func']); cov[k] = cov.get(k, False) or bool(x['covered'])
        perline[(x['file'], x['line'], x['col'], 'TF'[x['side']])].add(k)
    return cov, perline

def validate(full, variants=None, show=12):
    """Per outcome file with a replay profile (the arm's own, else final_seq): share of solved outcomes whose joined
    direction the replay covered, under the id join and under the old join (same line and direction, nearest llvm-cov
    column at or before the driver's: the inverse of shadow_evidence.lookup, first site ordinal). Most directions are
    covered either way, so the telling subset is 'decisive': sites where the replay covered exactly one side, where
    a wrong site or a flipped direction shows. 'differs' counts solved outcomes the two joins send to different keys."""
    full = full_name(full); out = []
    for v in variants or outcome_variants(full):
        for p in outcome_files(v, full):
            pd = next((x for x in (f'{os.path.dirname(p)}/replay/merged.profdata', f'{AP}/{v}/{full}/final_seq/replay/merged.profdata') if os.path.exists(x)), None)
            if not pd or _load(v, full).get('missing'): continue
            cov, perline = _covered(v, full, pd); t = collections.Counter(); bad = []; diff = []
            other = lambda k: k[:4] + ('F' if k[4] == 'T' else 'T',) + k[5:]
            for o in json.load(open(p)).get('outcomes', []):
                if o['outcome'] != 'solved': continue
                t['solved'] += 1
                keys, why = resolve(v, full, o.get('inst'), o['direction'])
                for k, _ in keys or ():
                    t['id'] += 1; t['id_cov'] += cov.get(k, False)
                    if cov.get(k, False) != cov.get(other(k), False): t['id_dec'] += 1; t['id_dec_cov'] += cov.get(k, False)
                    if not cov.get(k, False): bad.append(f"driver {o['line']}:{o['col']} {_dkey(o['direction'])} -> {k}")
                if isinstance(o['direction'], bool):
                    f = os.path.basename(o['path']); d = 'TF'[not o['direction']]
                    c = [k for k in perline if k[0] == f and k[1] == o['line'] and k[3] == d and k[2] <= o['col']]
                    if c:
                        k = min(perline[max(c, key=lambda k: k[2])], key=lambda k: k[3])
                        t['old'] += 1; t['old_cov'] += cov[k]
                        if cov[k] != cov.get(other(k), False): t['old_dec'] += 1; t['old_dec_cov'] += cov[k]
                        if keys:
                            t['both'] += 1
                            if k not in [x for x, _ in keys]: t['differs'] += 1; diff.append(f"driver {o['line']}:{o['col']} {_dkey(o['direction'])}: old {k[:5]} id {[x[:5] for x, _ in keys]}")
            out.append({'variant': v, 'file': p, 'profdata': pd, **t, 'not_covered': bad, 'differs_list': diff})
            if show is not None:
                pc = lambda a, b: f'{t[a]:4d}/{t[b]:4d} ({100 * t[a] / max(t[b], 1):5.1f}%)'
                print(f"  {v:9s} {os.path.relpath(os.path.dirname(p), f'{AP}/{v}/{full}'):17s} solved {t['solved']:4d} | id: covered {pc('id_cov', 'id')} decisive {pc('id_dec_cov', 'id_dec')}"
                      f" | old: covered {pc('old_cov', 'old')} decisive {pc('old_dec_cov', 'old_dec')} | differs {t['differs']}/{t['both']}")
                for b in sorted(set(bad))[:show]: print(f'      id join, not covered: {b}')
    return out

def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[1])
    ap.add_argument('app'); ap.add_argument('--variant', action='append', help='outcome variant(s); default: every variant with outcomes')
    ap.add_argument('--rebuild', action='store_true', help='ignore the cached maps')
    ap.add_argument('--validate', action='store_true', help='also check solved outcomes against the replay coverage')
    a = ap.parse_args(); full = full_name(a.app); vs = a.variant or outcome_variants(full)
    if a.rebuild:
        for v in vs: _load(v, full, True)
        _load.cache_clear()
    print(f'{a.app}: id join of DIODE outcomes (solved + unsat) per variant')
    print(f"  {'variant':9s} {'files':>5s} {'outcomes':>8s} {'mapped':>7s} {'%':>6s} {'unmapped':>8s}  reasons | map: decisions mapped / IR decisions, inventory sites reached")
    for v, s in stats(full, vs).items():
        b = build_stats(v, full); nd = sum(n for k, n in b.items() if k.startswith('decisions_unmapped_')) + b.get('decisions_mapped', 0)
        print(f"  {v:9s} {s['files']:5d} {s['outcomes']:8d} {s['mapped']:7d} {100 * s['mapped'] / max(s['outcomes'], 1):6.1f} {s['unmapped']:8d}  "
              f"{' '.join(f'{k}={n}' for k, n in sorted(s['reasons'].items())) or '-'} | {b.get('decisions_mapped', 0)}/{nd}, "
              f"{b.get('inventory_sites_reached', 0)}/{b.get('inventory_sites', 0)}" + (f" not_in_export={b['regions_not_in_export']}" if b.get('regions_not_in_export') else '')
              + (f" MISSING: {b['missing']}" if b.get('missing') else ''))
    compare_closed(full, variants=tuple(vs))
    if a.validate:
        print('\nsolved outcomes vs replay coverage (arm replay profile, else final_seq):'); validate(full, vs)

if __name__ == '__main__':
    main()
