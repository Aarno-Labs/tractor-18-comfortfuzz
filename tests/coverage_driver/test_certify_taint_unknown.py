"""Regression test: absence from a .calcs trace is not evidence of untaintedness.

`certify` classified a site that llvm-cov executed but that never appeared in a
DFSan trace as REACHED_UNTAINTED -- "the input does not control this branch".
That was unsound.  The two counts come from different binaries (an app's
`coverage/` and `o0dfsan/` trees), so reach in one says nothing about the other;
and within a single binary an untainted condition, an unreached branch, and an
uninstrumented one are all indistinguishable from the trace, because
`dfsan_log_branch` returns immediately when the dynamic label is zero.

The class is now REACHED_TAINT_UNKNOWN and counts toward `unknown_taint`.
"""
import pytest

from experiments.coverage_driver import certify
from experiments.coverage_driver.worklist import SiteCoverage

SOURCE = '/build/app/x.c'


@pytest.fixture
def stub_llvm_cov(monkeypatch):
    """One branch the coverage build executed, one it never reached."""
    branches = [
        certify.CovBranch(line=10, col=5, true_count=7, false_count=3),
        certify.CovBranch(line=20, col=9, true_count=0, false_count=0),
    ]
    monkeypatch.setattr(certify, 'llvm_cov_branches',
                        lambda *a, **k: branches)
    return branches


def _build(**kw):
    return certify.build(SiteCoverage(), 'bin', 'p.profdata', SOURCE,
                         inherit_switch_taint=False, **kw)


def test_executed_without_dfsan_evidence_is_unknown_not_untainted(stub_llvm_cov):
    cert = _build()
    assert cert.counts[certify.REACHED_TAINT_UNKNOWN] == 1
    assert cert.counts[certify.NEVER_REACHED] == 1


def test_unknown_taint_counts_both_classes(stub_llvm_cov):
    """The honest caveat covers executed-but-unevidenced sites, not just unreached
    ones.  Before the fix this was 1; silently excluding the reached-but-
    unevidenced site is what understated the uncertainty."""
    cert = _build()
    assert cert.unknown_taint == 2


def test_report_states_uncertainty_rather_than_untaintedness(stub_llvm_cov):
    """No line may assert input-independence from missing evidence."""
    text = _build().summary()
    assert 'REACHED_TAINT_UNKNOWN' in text
    # The old label and its claim.
    assert 'REACHED_UNTAINTED' not in text
    assert 'condition never tainted' not in text
    # The caveat must explain why silence is not evidence.
    assert 'NOT' in text and 'different binaries' in text


def test_old_name_is_gone():
    """Kept deliberately un-aliased: a stale reader should fail loudly rather
    than keep reading 'unknown' as 'untainted'."""
    assert not hasattr(certify, 'REACHED_UNTAINTED')
