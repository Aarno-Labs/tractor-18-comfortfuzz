#!/usr/bin/env python3
"""Per-direction ledger for the open-directions loop.

    ledger.py init <app> [--force]     seed ledger/<app>.json from the account variant's verdict file + audit_rows.csv
    ledger.py show <app>               counts by status / subreason / checked_by
    ledger.py report <app>             closed directions in three groups + the overturned log
    ledger.py refresh <app> [profdata] mark rows covered under the variant's current final profile (or the given one)

One row per direction that was ever missed in the account, keyed by the review key (common.py):
  status      covered | impossible | open | no_verdict
  subreason   dead | infeasible | fault_only | internal_only | harness_gap | seed_not_found | ''
  checked_by  coverage | diode_shadow | refuter | none     which mechanical step backs an 'impossible' (none = LLM only)
  evidence    {'reason': the reviewer's text, 'diode': {...}, 'covering': {variant, stage, seed}, 'refuter': {...}, ...}
  attempts    [{stage, inputs (digest of what the stage ran on), date, cost, result}]
  harness     sha256 of the harness the verdict was made on (status.json build.harness_sha256)
  state/kind  frontier | unreached | no_entry, branch kind (from the review)
A verdict stays until the harness hash changes. A stage skips a row whose last attempt for that stage has the same
inputs digest (tried()). Writes are atomic (tmp + rename) and keep the previous file as <app>.json.prev; a stage
that runs out of budget must simply not call save(), so the ledger is left as it was.
'overturned' (top level) logs every verdict a mechanical step reversed: key, the original class and reason, what
overturned it (coverage / diode / refuter) and the seed.
"""
import collections, csv, datetime, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C

LEDGER_DIR = os.path.join(C.HERE, 'ledger')
CLASS_MAP = {'dead': ('impossible', 'dead'), 'infeasible': ('impossible', 'infeasible'),
             'fault_only': ('impossible', 'fault_only'), 'internal_only': ('impossible', 'internal_only'),
             'harness_possible': ('open', 'harness_gap'), 'seed_reachable': ('open', 'seed_not_found'),
             'unknown': ('no_verdict', '')}


def now(): return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
def path(app): return os.path.join(LEDGER_DIR, C.short(app) + '.json')


def load(app):
    L = json.load(open(path(app)))
    return L


def save(L):
    os.makedirs(LEDGER_DIR, exist_ok=True)
    p = path(L['app']); L['updated'] = now(); tmp = p + '.tmp'
    json.dump(L, open(tmp, 'w'), indent=1)
    if os.path.exists(p): os.replace(p, p + '.prev')
    os.replace(tmp, p)


def new_row(k, status, subreason='', reason='', state='', kind='', harness=''):
    return {'file': k[0], 'line': k[1], 'col': k[2], 'ord': k[3], 'dir': k[4], 'function': k[5], 'status': status,
            'subreason': subreason, 'checked_by': 'none', 'evidence': {'reason': reason} if reason else {},
            'attempts': [], 'harness': harness, 'state': state, 'kind': kind}


def init(app, force=False):
    app = C.short(app)
    if os.path.exists(path(app)) and not force: raise SystemExit(f'{path(app)} exists (use --force)')
    v = C.account_variant(app); hh = C.harness_hash(v, app); d = C.directions(v, app)
    rows = {}
    vf = C.verdict_file(v, app)
    if os.path.exists(vf):
        for r in csv.DictReader(open(vf)):
            if r['dir'] not in 'TF': continue
            k = C.row_key(r); st, sub = CLASS_MAP.get(r.get('class', ''), ('no_verdict', ''))
            rows[C.kstr(k)] = new_row(k, st, sub, r.get('reason', ''), r.get('state', ''), r.get('kind', ''), hh)
    for k, cov in d.items():                       # missed with no verdict row; verdict rows that are in fact covered
        ks = C.kstr(k)
        if not cov and ks not in rows: rows[ks] = new_row(k, 'no_verdict', harness=hh)
        elif cov and ks in rows: rows[ks]['status'] = 'covered'
    stale = [ks for ks in rows if C.kparse(ks) not in d]
    L = {'app': app, 'variant': v, 'harness': hh, 'created': now(), 'total': d.totals.get('count'),
         'covered': d.totals.get('covered'), 'rows': rows, 'overturned': [], 'spend': [],
         'not_in_inventory': stale}
    cross_coverage(L)
    save(L)
    return L


def cross_coverage(L):
    """evidence['audit_covered_in'] = variants whose final corpus takes the direction (exact review key, so the
    function name guards against shifted lines). Computed for every non-covered row, open ones included: the audit
    file only lists closed rows. Seconds per app, no model."""
    app = L['app']; hit = collections.defaultdict(list)
    for v in C.variants(app):
        if v == L['variant']: continue
        pd = f'{C.arm_dir(v, app)}/final_seq/replay/merged.profdata'
        if not (os.path.exists(pd) and os.path.exists(C.binary(v, app))): continue
        try: d = C.directions(v, app)
        except Exception as e: print('  inventory failed', v, str(e)[:80]); continue
        for ks in L['rows']:
            if d.get(C.kparse(ks)): hit[ks].append(v)
    for ks, r in L['rows'].items():
        if hit.get(ks): r['evidence']['audit_covered_in'] = sorted(hit[ks])
        else: r['evidence'].pop('audit_covered_in', None)
    return hit


def refresh(L, profdata=None):
    """Mark rows covered under the account variant's current (or given) profile; returns the keys newly covered."""
    d = C.directions(L['variant'], L['app'], profdata); newly = []
    for ks, r in L['rows'].items():
        k = C.kparse(ks)
        if d.get(k) and r['status'] != 'covered':
            r['prev'] = {'status': r['status'], 'subreason': r['subreason']}; r['status'] = 'covered'; newly.append(ks)
    for k, cov in d.items():
        if not cov and C.kstr(k) not in L['rows']: L['rows'][C.kstr(k)] = new_row(k, 'no_verdict', harness=L['harness'])
    L['total'] = d.totals.get('count'); L['covered'] = d.totals.get('covered')
    return newly


def tried(row, stage, inputs):
    """True when the row's last attempt for *stage* ran on the same inputs digest (skip it)."""
    for a in reversed(row['attempts']):
        if a['stage'] == stage: return a.get('inputs') == inputs
    return False


def attempt(row, stage, inputs, result, cost=0.0, **extra):
    row['attempts'].append({'stage': stage, 'inputs': inputs, 'date': now(), 'cost': round(cost or 0, 4),
                            'result': result, **extra})


def overturn(L, ks, by, seed='', note=''):
    """An 'impossible' verdict disproved by a mechanical step: log it and reopen the row (seed_not_found until measured)."""
    r = L['rows'][ks]
    L['overturned'].append({'key': ks, 'class': r['subreason'], 'reason': r['evidence'].get('reason', ''), 'by': by,
                            'seed': seed, 'note': note, 'date': now()})
    r['prev'] = {'status': r['status'], 'subreason': r['subreason']}
    r['status'] = 'open'; r['subreason'] = 'seed_not_found'; r['checked_by'] = by


def select(L, status=None, subreason=None, checked_by=None):
    return [ks for ks, r in L['rows'].items() if (status is None or r['status'] == status)
            and (subreason is None or r['subreason'] == subreason) and (checked_by is None or r['checked_by'] == checked_by)]


def counts(L):
    c = collections.Counter()
    for r in L['rows'].values():
        c[(r['status'], r['subreason'], r['checked_by'] if r['status'] == 'impossible' else '')] += 1
    return c


def show(L):
    print(f"{L['app']} ({L['variant']}): {L['covered']} / {L['total']} covered, {len(L['rows'])} ledger rows, "
          f"{len(L['overturned'])} overturned, spend ${sum(s['usd'] for s in L['spend']):.2f}")
    for (st, sub, by), n in sorted(counts(L).items()): print(f'  {st:11s} {sub:15s} {by:13s} {n}')


def report(L):
    """Closed rows in the three groups of the handoff, then the overturned log."""
    g = collections.defaultdict(list)
    for ks, r in sorted(L['rows'].items(), key=lambda x: C.kparse(x[0])):
        if r['status'] != 'impossible': continue
        refuted = any(a['stage'] == 'refuter' for a in r['attempts'])
        grp = ('corroborated by DIODE' if r['checked_by'] == 'diode_shadow' else
               'LLM reasoning, refutation failed' if r['checked_by'] == 'refuter' or refuted else 'LLM reasoning alone')
        g[grp].append((ks, r))
    out = [f"# {L['app']} ({L['variant']}): closed directions by backing, {L['updated']}", '']
    for grp in ('corroborated by DIODE', 'LLM reasoning, refutation failed', 'LLM reasoning alone'):
        out.append(f'## {grp}: {len(g[grp])}')
        for ks, r in g[grp]:
            ev = r['evidence']; extra = (ev.get('diode') or {}).get('blocking') or ''
            out.append(f"- {r['file']}:{r['line']}:{r['col']} {r['dir']} {r['function']} [{r['subreason']}]"
                       + (f' blocked by {extra}' if extra else ''))
        out.append('')
    out.append(f"## Overturned: {len(L['overturned'])}")
    for o in L['overturned']:
        out.append(f"- {o['key']} was {o['class']} (\"{o['reason'][:140]}\"); overturned by {o['by']}; seed {o['seed']}")
    return '\n'.join(out)


if __name__ == '__main__':
    cmd, app = sys.argv[1], sys.argv[2]
    if cmd == 'init': show(init(app, '--force' in sys.argv))
    elif cmd == 'show': show(load(app))
    elif cmd == 'report': print(report(load(app)))
    elif cmd == 'refresh':
        L = load(app); n = refresh(L, sys.argv[3] if len(sys.argv) > 3 else None); save(L); print(len(n), 'newly covered'); show(L)
