"""Rate-limit resume and a shared USD budget for the LLM stages.

run_cli(cmd, cwd, timeout, log): runs the claude CLI in print mode; when the result is the usage-limit error
("You've hit your 5-hour limit · resets 10:20pm (UTC)", is_error true) or an overload / 429, it waits until the
stated reset (plus a margin) or LLM_LIMIT_RETRY_SECS, and runs the same call again, up to LLM_LIMIT_WAIT_MAX
seconds in total (default 8 h). The round is stateless (--no-session-persistence), so a retry is a fresh round.
Budget: every round's cost is appended to LLM_BUDGET_FILE (default $COMFORT_FUZZ_WORK/arms_param/llm_budget.json)
under a file lock; over_budget() is true once the ledger total reaches LLM_BUDGET_USD (default 150), and the stage
loops stop cleanly before starting another round. LLM_BUDGET_USD=0 disables it.
Credentials: the CLI finds them itself, from ANTHROPIC_API_KEY in the environment or from a login in the home
directory. Nothing here reads, stores or logs a key. require_auth() says what is missing before a model step starts.
The CLI is CLAUDE_CLI, else `claude` on PATH, else ~/.local/bin/claude.
"""
import datetime, fcntl, json, os, re, shutil, subprocess, sys, time
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from util.paths import WORK_DIR   # noqa: E402
from util import launch  # noqa: E402
CLAUDE = os.environ.get('CLAUDE_CLI') or shutil.which('claude') or os.path.expanduser('~/.local/bin/claude')
LIMIT_RE = re.compile(r"hit your .{0,20}limit|usage limit|rate.?limit|overloaded|\b429\b|too many requests", re.I)
RESET_RE = re.compile(r"resets?\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s*\(?(UTC)?", re.I)
BUDGET_FILE = os.environ.get('LLM_BUDGET_FILE', WORK_DIR + '/arms_param/llm_budget.json')
BUDGET_USD = float(os.environ.get('LLM_BUDGET_USD', '150'))
# Per-application cap. The spend of one app is every ledger entry of the run-name family on it
# (who = <family><n>/<app>/...; run, run2, ... are one family); the cap is LLM_APP_BUDGET_USD
# (default 40) or the ledger's app_caps[<app>]. 0 disables.
APP_BUDGET_USD = float(os.environ.get('LLM_APP_BUDGET_USD', '40'))
WAIT_MAX = int(os.environ.get('LLM_LIMIT_WAIT_MAX', str(8 * 3600)))
RETRY_SECS = int(os.environ.get('LLM_LIMIT_RETRY_SECS', '900'))


def auth_mode():
    """'api_key', 'login' or None: how the CLI will authenticate, without reading any secret."""
    if os.environ.get('ANTHROPIC_API_KEY'): return 'api_key'
    if os.path.exists(os.path.expanduser('~/.claude/.credentials.json')): return 'login'
    return None


def auth_problem(cli=None):
    """None when a model step can run, else the reason as one message for the user."""
    cli = cli or CLAUDE
    if not (os.path.isfile(cli) and os.access(cli, os.X_OK)):
        return 'the Claude Code CLI was not found at %s (set CLAUDE_CLI, or put `claude` on PATH)' % cli
    if not auth_mode():
        return ('no model credentials: sign in once with `brcov login` (`claude auth login` outside the image), '
                'or set ANTHROPIC_API_KEY in the environment of this run (docker run -e ANTHROPIC_API_KEY)')
    return None


def require_auth(log, cli=None):
    """Exit before a model step that cannot run."""
    why = auth_problem(cli)
    if why: log('model step not run:', why); sys.exit(3)
    if auth_mode() == 'login': log('model credentials: a login, not an API key; the USD figures are estimates, not a bill')


def limit_text(raw, res):
    t = ((res or {}).get('result') or '') if res else ''
    t = t + ' ' + (raw or '')[:2000]
    if res and not res.get('is_error') and not (res.get('subtype') or '').startswith('error'): return None
    m = LIMIT_RE.search(t)
    return t.strip()[:300] if m else None


def wait_for_reset(text, now=None):
    """Seconds to sleep: until the stated reset + 120 s, else RETRY_SECS."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    m = RESET_RE.search(text or '')
    if not m: return RETRY_SECS
    h, mi, ap = int(m.group(1)), int(m.group(2) or 0), (m.group(3) or '').lower()
    if ap == 'pm' and h < 12: h += 12
    if ap == 'am' and h == 12: h = 0
    t = now.replace(hour=h % 24, minute=mi, second=0, microsecond=0)
    if t <= now: t += datetime.timedelta(days=1)
    return max(60, int((t - now).total_seconds()) + 120)


def run_cli(cmd, cwd, timeout, log):
    """-> (raw_stdout, stderr, rc, wall_secs, retries). Retries on the usage-limit error."""
    waited, retries, t0 = 0, 0, time.time()
    env = {k: v for k, v in os.environ.items() if not k.startswith('CLAUDE')}
    while True:
        d = launch.run(cmd, cwd=cwd or os.getcwd(), capture=True, timeout=timeout, env=env)
        raw, err, rc = ((d.out or ''), 'timeout', -9) if d.timed_out else (d.out.strip(), d.err, d.rc)
        try: res = json.loads(raw)
        except Exception: res = None
        lt = limit_text(raw if res is None else '', res) if res is not None else limit_text(err + raw, None)
        if not lt or waited >= WAIT_MAX:
            return raw, err, rc, round(time.time() - t0, 1), retries
        s = min(wait_for_reset(lt), WAIT_MAX - waited)
        log('usage limit: %s; waiting %d s then retrying the round (retry %d)' % (lt[:120], s, retries + 1))
        time.sleep(s); waited += s; retries += 1


def _ledger(fn):
    os.makedirs(os.path.dirname(BUDGET_FILE), exist_ok=True)
    with open(BUDGET_FILE + '.lock', 'w') as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try: L = json.load(open(BUDGET_FILE))
        except Exception: L = {'cap_usd': BUDGET_USD, 'entries': []}
        r = fn(L)
        json.dump(L, open(BUDGET_FILE, 'w'), indent=1)
        return r


def add_cost(cost, who):
    if not cost: return
    _ledger(lambda L: L['entries'].append({'t': time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime()), 'who': who, 'usd': round(float(cost), 4),
                                         'auth': auth_mode()}))


def total():
    return _ledger(lambda L: round(sum(e['usd'] for e in L['entries']), 2))


def family(variant):
    return re.sub(r'\d+$', '', variant or '')


def app_spent(app, variant):
    fam = family(variant); rx = re.compile(r'^%s\d*/%s/' % (re.escape(fam), re.escape(app)))
    return _ledger(lambda L: round(sum(e['usd'] for e in L['entries'] if rx.match(e.get('who', ''))), 2))


def app_cap(app):
    return _ledger(lambda L: float((L.get('app_caps') or {}).get(app, APP_BUDGET_USD)))


def over_budget(log=None, app=None, variant=None):
    """True when the aggregate cap (LLM_BUDGET_USD, 0 = off) or, with app and variant, this app's per-family cap is reached."""
    if BUDGET_USD > 0:
        t = total()
        if t >= BUDGET_USD:
            if log: log('LLM budget reached: $%.2f of $%.0f in %s; stopping before the next round' % (t, BUDGET_USD, BUDGET_FILE))
            return True
    if app and variant:
        cap = app_cap(app)
        if cap > 0:
            t = app_spent(app, variant)
            if t >= cap:
                if log: log('LLM budget for %s reached: $%.2f of $%.0f (family %s); stopping before the next round' % (app, t, cap, family(variant)))
                return True
    return False
