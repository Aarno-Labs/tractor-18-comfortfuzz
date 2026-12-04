"""Passive ingest-and-certify (T1): certify an existing corpus, run nothing.

The load-bearing properties:

  * honesty -- with no solver outcomes supplied, a passive certificate may
    only use TAINTED_COVERED / TAINTED_OPEN / REACHED_TAINT_UNKNOWN /
    NEVER_REACHED, and saturation is withheld while anything is unresolved
    (open, timed out, or diverged);
  * provenance -- solver outcomes only apply when their binding metadata
    (originating-corpus manifest, inventory hash, app) matches what is being
    certified, orphan .calcs are never evidence, and an incomplete corpus is
    refused rather than silently understated;
  * fidelity -- given the driver's saved outcomes for the same corpus, the
    passive certificate must reproduce the driver-built one exactly.
"""
import json
import os

import pytest

from experiments.coverage_driver import afl_arm
from experiments.coverage_driver import certify
from experiments.coverage_driver.sites import Site
from experiments.coverage_driver.worklist import (
    OUTCOME_DIVERGED, OUTCOME_SOLVED, OUTCOME_TIMEOUT, OUTCOME_UNSAT,
    SiteCoverage, Target,
)

SOURCE = '/build/app/x.c'


def bool_rec(guid, line, col, result, path=SOURCE):
    return {'type': 'bool', 'id': guid, 'path': path, 'line': line, 'col': col,
            'result': 'True' if result else 'False'}


def switch_rec(guid, line, col, value, cases, path=SOURCE):
    return {'type': 'switch', 'id': guid, 'path': path, 'line': line,
            'col': col, 'value': value, 'cases': cases}


def write_corpus(directory, seeds):
    """*seeds*: name -> list of calcs records (None = seed without .calcs)."""
    for name, records in seeds.items():
        (directory / name).write_bytes(name.encode())
        if records is not None:
            (directory / (name + '.calcs')).write_text(
                json.dumps({'extra': records}))


# A stub llvm-cov export whose inventory hash is deterministic; used both to
# stub certify's export call and to pin outcome files to "this" binary.
STUB_EXPORT = {'data': [{
    'files': [{'filename': SOURCE,
               'branches': [[10, 5, 10, 20, 7, 3, 0, 0, 4]]}],
    'totals': {'branches': {'count': 2, 'covered': 2, 'percent': 100.0}},
}]}
STUB_INVENTORY = afl_arm.inventory_hash(STUB_EXPORT)


@pytest.fixture
def stub_llvm(monkeypatch):
    """Stub both llvm-cov views certify uses: show (branches) and export."""
    branches = [
        certify.CovBranch(line=10, col=5, true_count=7, false_count=3),
        certify.CovBranch(line=40, col=2, true_count=5, false_count=0),
        certify.CovBranch(line=20, col=9, true_count=0, false_count=0),
        certify.CovBranch(line=50, col=1, true_count=2, false_count=1),
    ]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    monkeypatch.setattr(afl_arm, 'run_export', lambda *a, **k: STUB_EXPORT)
    return branches


def make_meta(tmp_path, corpus_dir, inventory_hash=STUB_INVENTORY, **over):
    """A valid binding for outcomes computed from *corpus_dir*."""
    exe = tmp_path / 'dfsan_bin'
    if not exe.exists():
        exe.write_bytes(b'\x7fELF-dfsan')
    seeds = [os.path.join(str(corpus_dir), f)
             for f in sorted(os.listdir(str(corpus_dir)))
             if not f.endswith('.calcs')]
    meta = certify.outcomes_meta('test_app_info', str(exe),
                                 {'max_rounds': 3, 'solver_timeout': 5000},
                                 seeds, inventory_hash)
    meta.update(over)
    return meta


# -- assemble_coverage -------------------------------------------------------

def test_assemble_rebuilds_coverage_from_calcs(tmp_path):
    write_corpus(tmp_path, {
        'a.bin': [bool_rec('g1', 10, 5, True), switch_rec('g2', 30, 3, 1, [1, 2])],
        'b.bin': [bool_rec('g1', 10, 5, False)],
    })
    scan = certify.assemble_coverage(str(tmp_path))
    cov = scan.coverage
    s10 = Site(SOURCE, 10, 5)
    s30 = Site(SOURCE, 30, 3)
    assert cov.covered[s10] == {True, False}
    assert cov.covered[s30] == {1}
    assert cov.kind[s30] == 'switch'
    assert cov.cases[s30] == (1, 2)
    assert cov.missing(s30) == {2, None}
    assert (scan.calcs_files, scan.seed_files) == (2, 2)
    assert scan.seeds_without_calcs == 0
    assert scan.calcs_without_seed == 0


def test_orphan_calcs_are_excluded_from_evidence(tmp_path):
    """An orphan trace describes an input the corpus cannot reproduce: it is
    counted, but its records never become evidence -- otherwise a branch
    reads tainted-covered with no seed in the profdata corpus reaching it."""
    write_corpus(tmp_path, {'a.bin': [bool_rec('g1', 10, 5, True)],
                            'c.bin': None})
    (tmp_path / 'd.bin.calcs').write_text(
        json.dumps({'extra': [bool_rec('g9', 90, 1, True)]}))
    scan = certify.assemble_coverage(str(tmp_path))
    assert scan.seeds_without_calcs == 1
    assert scan.calcs_without_seed == 1
    assert Site(SOURCE, 90, 1) not in scan.coverage.covered


def test_malformed_calcs_raises(tmp_path):
    (tmp_path / 'a.bin').write_bytes(b'\x00')
    (tmp_path / 'a.bin.calcs').write_text('{not json')
    with pytest.raises(ValueError):
        certify.assemble_coverage(str(tmp_path))


# -- passive classification --------------------------------------------------

def _passive_cert(tmp_path):
    write_corpus(tmp_path, {
        'a.bin': [bool_rec('g1', 10, 5, True), bool_rec('g2', 40, 2, True)],
        'b.bin': [bool_rec('g1', 10, 5, False)],
    })
    scan = certify.assemble_coverage(str(tmp_path))
    return certify.build(scan.coverage, 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False)


def test_passive_certificate_uses_only_honest_classes(tmp_path, stub_llvm):
    cert = _passive_cert(tmp_path)
    assert cert.counts[certify.TAINTED_COVERED] == 1        # (10,5)
    assert cert.counts[certify.TAINTED_OPEN] == 1           # (40,2) False missing
    assert cert.counts[certify.NEVER_REACHED] == 1          # (20,9)
    assert cert.counts[certify.REACHED_TAINT_UNKNOWN] == 1  # (50,1)
    assert cert.counts[certify.TAINTED_UNSAT] == 0
    assert cert.counts[certify.TAINTED_TIMEOUT] == 0
    assert cert.counts[certify.TAINTED_DIVERGED] == 0


# -- saturation --------------------------------------------------------------

def _cert_with_outcome(tmp_path, monkeypatch, outcome):
    branches = [certify.CovBranch(40, 2, 5, 0)]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    write_corpus(tmp_path, {'a.bin': [bool_rec('g2', 40, 2, True)]})
    cov = certify.assemble_coverage(str(tmp_path)).coverage
    if outcome is not None:
        cov.record_outcome(Site(SOURCE, 40, 2), False, outcome)
    return certify.build(cov, 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False)


def test_timeout_withholds_saturation(tmp_path, monkeypatch):
    """A certificate made of timeouts must not print a proof: saturation
    requires OPEN == TIMEOUT == DIVERGED == 0."""
    cert = _cert_with_outcome(tmp_path, monkeypatch, OUTCOME_TIMEOUT)
    assert cert.counts[certify.TAINTED_TIMEOUT] == 1
    assert cert.counts[certify.TAINTED_OPEN] == 0
    assert not cert.tainted_saturated
    assert 'CLAIM WITHHELD' in cert.summary()


def test_divergence_withholds_saturation(tmp_path, monkeypatch):
    cert = _cert_with_outcome(tmp_path, monkeypatch, OUTCOME_DIVERGED)
    assert cert.counts[certify.TAINTED_DIVERGED] == 1
    assert not cert.tainted_saturated


def test_unsat_alone_still_saturates(tmp_path, monkeypatch):
    cert = _cert_with_outcome(tmp_path, monkeypatch, OUTCOME_UNSAT)
    assert cert.counts[certify.TAINTED_UNSAT] == 1
    assert cert.tainted_saturated


# -- solver-outcome persistence and binding ----------------------------------

def _driver_coverage(tmp_path):
    """Simulate the in-memory state a driver run leaves behind."""
    write_corpus(tmp_path, {
        'a.bin': [bool_rec('g1', 10, 5, True), bool_rec('g2', 40, 2, True),
                  bool_rec('g3', 41, 2, True), bool_rec('g4', 42, 2, True)],
        'b.bin': [bool_rec('g1', 10, 5, False)],
    })
    cov = certify.assemble_coverage(str(tmp_path)).coverage
    cov.record_outcome(Site(SOURCE, 40, 2), False, OUTCOME_UNSAT, 'a.bin')
    cov.record_outcome(Site(SOURCE, 41, 2), False, OUTCOME_TIMEOUT)
    cov.record_outcome(Site(SOURCE, 42, 2), False, OUTCOME_DIVERGED)
    return cov


def _roundtrip(tmp_path, cov):
    path = str(tmp_path / 'solver_outcomes.json')
    saved = certify.save_outcomes(cov, path, make_meta(tmp_path, tmp_path))
    fresh = certify.assemble_coverage(str(tmp_path)).coverage
    applied = certify.apply_outcomes(fresh, certify.load_outcomes(path)['outcomes'])
    return saved, applied, fresh


def test_outcomes_roundtrip_restores_solver_classes(tmp_path, monkeypatch):
    branches = [certify.CovBranch(40, 2, 5, 0), certify.CovBranch(41, 2, 5, 0),
                certify.CovBranch(42, 2, 5, 0)]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    cov = _driver_coverage(tmp_path)
    saved, applied, fresh = _roundtrip(tmp_path, cov)
    assert saved > applied      # SOLVED entries saved for the record...
    assert applied == 3         # ...but only the three evidence classes apply
    cert = certify.build(fresh, 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False)
    assert cert.counts[certify.TAINTED_UNSAT] == 1
    assert cert.counts[certify.TAINTED_TIMEOUT] == 1
    assert cert.counts[certify.TAINTED_DIVERGED] == 1
    assert cert.counts[certify.TAINTED_OPEN] == 0
    # unsat provenance survives the round trip
    assert fresh.unsat_from[Target(Site(SOURCE, 40, 2), False)] == {'a.bin'}


def test_passive_plus_outcomes_matches_driver_certificate(tmp_path, monkeypatch):
    """The S7 cross-check property: certifying passively with the driver's
    saved outcomes must equal certifying the driver's own state."""
    branches = [certify.CovBranch(10, 5, 7, 3), certify.CovBranch(40, 2, 5, 0),
                certify.CovBranch(41, 2, 5, 0), certify.CovBranch(42, 2, 5, 0),
                certify.CovBranch(20, 9, 0, 0)]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    cov = _driver_coverage(tmp_path)
    driver_cert = certify.build(cov, 'bin', 'p.profdata', SOURCE,
                                inherit_switch_taint=False)
    _, _, fresh = _roundtrip(tmp_path, cov)
    passive_cert = certify.build(fresh, 'bin', 'p.profdata', SOURCE,
                                 inherit_switch_taint=False)
    assert passive_cert.counts == driver_cert.counts
    assert certify.certificate_json(passive_cert) == \
        certify.certificate_json(driver_cert)


def test_save_refuses_unbound_meta(tmp_path):
    cov = SiteCoverage()
    with pytest.raises(ValueError, match='binding'):
        certify.save_outcomes(cov, str(tmp_path / 'o.json'), {'app': 'x'})


def test_solved_outcome_is_not_transferable(tmp_path, monkeypatch):
    """A SOLVED verdict in the file is someone else's coverage.  If this
    corpus's .calcs do not show the direction taken, it stays OPEN."""
    branches = [certify.CovBranch(40, 2, 5, 0)]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    write_corpus(tmp_path, {'a.bin': [bool_rec('g2', 40, 2, True)]})
    cov = certify.assemble_coverage(str(tmp_path)).coverage
    n = certify.apply_outcomes(cov, [{'path': SOURCE, 'line': 40, 'col': 2,
                                      'direction': False,
                                      'outcome': OUTCOME_SOLVED}])
    assert n == 0
    cert = certify.build(cov, 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False)
    assert cert.counts[certify.TAINTED_OPEN] == 1
    assert cert.counts[certify.TAINTED_COVERED] == 0


def test_corpus_evidence_beats_stale_unsat(tmp_path, monkeypatch):
    """An outcome file claiming UNSAT for a direction this corpus actually
    takes must lose: record_outcome never downgrades SOLVED."""
    branches = [certify.CovBranch(10, 5, 7, 3)]
    monkeypatch.setattr(certify, 'llvm_cov_branches', lambda *a, **k: branches)
    write_corpus(tmp_path, {'a.bin': [bool_rec('g1', 10, 5, True)],
                            'b.bin': [bool_rec('g1', 10, 5, False)]})
    cov = certify.assemble_coverage(str(tmp_path)).coverage
    certify.apply_outcomes(cov, [{'path': SOURCE, 'line': 10, 'col': 5,
                                  'direction': True, 'outcome': OUTCOME_UNSAT}])
    cert = certify.build(cov, 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False)
    assert cert.counts[certify.TAINTED_COVERED] == 1
    assert cert.counts[certify.TAINTED_UNSAT] == 0


def test_load_rejects_v1_and_unknown_versions(tmp_path):
    path = str(tmp_path / 'o.json')
    for version in (1, 99):
        with open(path, 'w') as f:
            json.dump({'version': version, 'outcomes': []}, f)
        with pytest.raises(ValueError):
            certify.load_outcomes(path)


# -- binding verification ----------------------------------------------------

def _digests(corpus_dir):
    return {afl_arm.sha256_file(os.path.join(str(corpus_dir), f))
            for f in os.listdir(str(corpus_dir)) if not f.endswith('.calcs')}


def test_binding_accepts_matching_origin(tmp_path):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)]})
    meta = make_meta(tmp_path, corpus)
    assert certify.verify_outcomes_binding(meta, _digests(corpus),
                                           STUB_INVENTORY) == []


def test_binding_refuses_foreign_corpus(tmp_path):
    """Outcomes from arm A must not certify arm B: the originating corpus
    manifest must be contained in the corpus being certified."""
    a = tmp_path / 'arm_a'
    b = tmp_path / 'arm_b'
    a.mkdir(), b.mkdir()
    write_corpus(a, {'a.bin': [bool_rec('g1', 10, 5, True)]})
    write_corpus(b, {'other.bin': [bool_rec('g1', 10, 5, True)]})
    meta = make_meta(tmp_path, a)
    problems = certify.verify_outcomes_binding(meta, _digests(b), STUB_INVENTORY)
    assert any('different corpus' in p for p in problems)


def test_binding_refuses_rebuilt_binary(tmp_path):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)]})
    meta = make_meta(tmp_path, corpus, inventory_hash='sha256:other-build')
    problems = certify.verify_outcomes_binding(meta, _digests(corpus),
                                               STUB_INVENTORY)
    assert any('inventory hash mismatch' in p for p in problems)


def test_binding_refuses_unpinned_by_default(tmp_path):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)]})
    meta = make_meta(tmp_path, corpus, inventory_hash=None)
    problems = certify.verify_outcomes_binding(meta, _digests(corpus),
                                               STUB_INVENTORY)
    assert any('no inventory hash' in p for p in problems)
    assert certify.verify_outcomes_binding(meta, _digests(corpus),
                                           STUB_INVENTORY,
                                           allow_unpinned=True) == []


def test_binding_checks_app_and_dfsan_binary(tmp_path):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)]})
    meta = make_meta(tmp_path, corpus)
    assert any('app' in p for p in certify.verify_outcomes_binding(
        meta, _digests(corpus), STUB_INVENTORY, expect_app='other_info'))
    other = tmp_path / 'other_bin'
    other.write_bytes(b'different')
    assert any('sha256 mismatch' in p for p in certify.verify_outcomes_binding(
        meta, _digests(corpus), STUB_INVENTORY, dfsan_binary=str(other)))


# -- the command -------------------------------------------------------------

def _cli(corpus, json_out, *extra):
    return certify.main(['--calcs-dir', str(corpus), '--binary', 'bin',
                         '--profdata', 'p.profdata', '--source', SOURCE,
                         '--strict-observed-taint', '--json-out', json_out]
                        + list(extra))


def test_cli_passive_end_to_end(tmp_path, stub_llvm, capsys):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {
        'a.bin': [bool_rec('g1', 10, 5, True), bool_rec('g2', 40, 2, True)],
        'b.bin': [bool_rec('g1', 10, 5, False)],
    })
    json_out = str(tmp_path / 'cert.json')
    assert _cli(corpus, json_out) == 0
    assert 'Passive certificate' in capsys.readouterr().out
    with open(json_out) as f:
        payload = json.load(f)
    assert payload['mode'] == 'passive'
    assert payload['outcomes_file'] is None
    assert payload['corpus_complete'] is True
    assert payload['inventory_hash'] == STUB_INVENTORY
    (cert,) = payload['certificates']
    assert cert['counts'][certify.TAINTED_OPEN] == 1
    assert cert['counts'][certify.TAINTED_UNSAT] == 0


def test_cli_refuses_incomplete_corpus_by_default(tmp_path, stub_llvm):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)],
                          'lonely.bin': None})
    json_out = str(tmp_path / 'cert.json')
    assert _cli(corpus, json_out) == 2
    assert not os.path.exists(json_out)
    # The diagnostic override proceeds but marks the output as incomplete.
    assert _cli(corpus, json_out, '--allow-incomplete-corpus') == 0
    with open(json_out) as f:
        assert json.load(f)['corpus_complete'] is False


def test_cli_verifies_outcome_binding(tmp_path, stub_llvm):
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g2', 40, 2, True)]})
    cov = certify.assemble_coverage(str(corpus)).coverage
    cov.record_outcome(Site(SOURCE, 40, 2), False, OUTCOME_UNSAT, 'a.bin')

    good = str(tmp_path / 'good.json')
    certify.save_outcomes(cov, good, make_meta(tmp_path, corpus))
    json_out = str(tmp_path / 'cert.json')
    assert _cli(corpus, json_out, '--outcomes', good) == 0
    with open(json_out) as f:
        payload = json.load(f)
    assert payload['mode'] == 'driver-outcomes'
    assert payload['outcomes_applied'] == 1
    (cert,) = payload['certificates']
    assert cert['counts'][certify.TAINTED_UNSAT] == 1

    # Same outcomes, wrong binary: refused before anything is applied.
    bad = str(tmp_path / 'bad.json')
    certify.save_outcomes(cov, bad, make_meta(tmp_path, corpus,
                                              inventory_hash='sha256:stale'))
    assert _cli(corpus, json_out, '--outcomes', bad) == 2


def test_cli_refuses_empty_corpus(tmp_path, stub_llvm):
    corpus = tmp_path / 'empty'
    corpus.mkdir()
    (corpus / 'a.bin').write_bytes(b'\x00')
    rc = certify.main(['--calcs-dir', str(corpus), '--binary', 'bin',
                       '--profdata', 'p.profdata', '--source', SOURCE,
                       '--allow-incomplete-corpus'])
    assert rc == 2


# -- untraceable seeds --------------------------------------------------------

def test_untraceable_manifest_excuses_exactly_matching_seeds(tmp_path,
                                                             stub_llvm):
    """dfsan_parse aborts deterministically on some inputs; those seeds are
    excusable only via the digest-checked manifest, and the count lands in
    the JSON as untraceable_excused with corpus_complete still true."""
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)],
                          'fp.bin': None})
    manifest = str(tmp_path / 'untraceable.json')
    n = certify.write_untraceable_manifest(str(corpus), manifest,
                                           reason='fp write abort')
    assert n == 1
    json_out = str(tmp_path / 'cert.json')
    rc = _cli(corpus, json_out, '--untraceable', manifest)
    assert rc == 0
    with open(json_out) as f:
        payload = json.load(f)
    assert payload['untraceable_excused'] == 1
    assert payload['corpus_complete'] is True


def test_untraceable_manifest_rejects_changed_content(tmp_path, stub_llvm):
    """The excusal is bound to content: a seed swapped after the manifest was
    written is NOT excused."""
    corpus = tmp_path / 'corpus'
    corpus.mkdir()
    write_corpus(corpus, {'a.bin': [bool_rec('g1', 10, 5, True)],
                          'fp.bin': None})
    manifest = str(tmp_path / 'untraceable.json')
    certify.write_untraceable_manifest(str(corpus), manifest)
    (corpus / 'fp.bin').write_bytes(b'swapped content')
    rc = _cli(corpus, str(tmp_path / 'cert.json'), '--untraceable', manifest)
    assert rc == 2
