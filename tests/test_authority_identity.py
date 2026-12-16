"""T8 authority identity: a stable, tamper-evident join key that survives
revocation and distinguishes mandates that share policy terms.

These are the regression gate for the additive T8 change. They assert the
behaviour only (no direct call into the identity helper), so the default
no-identity path stays byte-identical and the identity path is opt-in.
"""
import copy

import pytest

from algovoi_agent_guard import intent, keys, mandate, receipt
from algovoi_agent_guard.guard import Guard
from algovoi_agent_guard.ledger import Ledger
from algovoi_agent_guard.verify import verify_decision, verify_settlement

NOW = __import__("datetime").datetime(2026, 11, 23, 8, 0, 0, tzinfo=__import__("datetime").timezone.utc)
AGENT = "sha256:" + "b3" * 32
EXPIRES = "2026-11-23T09:00:00Z"


def _guard(env, tmp_path, name="l"):
    return Guard(env, Ledger(tmp_path / f"{name}.jsonl"), AGENT, now_fn=lambda: NOW)


def _allow(env, priv, tmp_path, name="l", charge_id="c-1"):
    g = _guard(env, tmp_path, name)
    i = intent.make_intent(charge_id=charge_id, mandate_ref=env["mandate_ref"],
                           payee="vendor-1", amount=100, at=NOW)
    r = g.decide(i, intent.approve(g._gref("ALLOW"), i, priv, EXPIRES))
    assert r["verdict"] == "ALLOW"
    return g, r


# --- envelope shape -------------------------------------------------------

def test_no_identity_envelope_unchanged():
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv, now=NOW)
    assert "issuer" not in env and "delegatee" not in env


def test_identity_is_signed_into_the_envelope():
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    assert env["issuer"] == "iss-A" and env["delegatee"] == "dlg-B"
    ok, reasons = mandate.verify_mandate(env)
    assert ok, reasons


def test_partial_identity_refused():
    priv, pub = keys.generate_keypair()
    with pytest.raises(mandate.MandateError):
        mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv, issuer="x", now=NOW)


def test_empty_identity_refused():
    priv, pub = keys.generate_keypair()
    with pytest.raises(mandate.MandateError):
        mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                              issuer="", delegatee="dlg-B", now=NOW)


def test_tampered_identity_refused():
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    bad = dict(env)
    bad["issuer"] = "iss-EVE"
    ok, reasons = mandate.verify_mandate(bad)
    assert not ok


# --- identity stability / distinctness -----------------------------------

def test_authority_ref_stable_across_revocation(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    g = _guard(env, tmp_path)
    before = g.authority_ref_
    assert before is not None
    g.set_envelope(mandate.revoke(env, priv))
    assert g.authority_ref_ == before


def test_authority_ref_distinct_across_pairs(tmp_path):
    priv, pub = keys.generate_keypair()
    e1 = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                               issuer="iss-A", delegatee="dlg-B", now=NOW)
    e2 = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                               issuer="iss-C", delegatee="dlg-B", now=NOW)
    assert _guard(e1, tmp_path, "l1").authority_ref_ != _guard(e2, tmp_path, "l2").authority_ref_


def test_authority_ref_distinguishes_identical_policy_terms(tmp_path):
    # The T8 point: a digest of common policy terms collides for distinct
    # mandates; the authority identity does not.
    priv, pub = keys.generate_keypair()
    e1 = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv, payee="vendor-1",
                               issuer="iss-A", delegatee="dlg-B", now=NOW)
    e2 = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv, payee="vendor-1",
                               issuer="iss-X", delegatee="dlg-Y", now=NOW)
    g1, g2 = _guard(e1, tmp_path, "l1"), _guard(e2, tmp_path, "l2")
    assert g1.policy_ref == g2.policy_ref          # policy digest collides
    assert g1.authority_ref_ != g2.authority_ref_  # authority identity does not


# --- decision + settlement carry-through ---------------------------------

def test_receipt_carries_authority_ref(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    g, r = _allow(env, priv, tmp_path)
    assert r["authority_ref"] == g.authority_ref_
    ok, reasons = verify_decision(env, r, g.ledger.snapshot())
    assert ok, reasons


def test_tampered_receipt_authority_ref_rejected(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    g, r = _allow(env, priv, tmp_path)
    from algovoi_agent_guard import jcs
    bad = copy.deepcopy(r)
    bad["authority_ref"] = "sha256:" + "00" * 32
    bad["receipt_ref"] = jcs.ref({k: v for k, v in bad.items() if k != "receipt_ref"})
    ok, reasons = verify_decision(env, bad, g.ledger.snapshot())
    assert not ok
    assert any("authority_ref does not recompute" in x for x in reasons)


def test_settlement_carries_authority_ref(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    g, r = _allow(env, priv, tmp_path)
    s = receipt.bind_settlement(r, "tx:0xabc123")
    assert s["authority_ref"] == r["authority_ref"]
    ok, reasons = verify_settlement(env, r, s, g.ledger.snapshot())
    assert ok, reasons


def test_tampered_settlement_authority_ref_rejected(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv,
                                issuer="iss-A", delegatee="dlg-B", now=NOW)
    g, r = _allow(env, priv, tmp_path)
    from algovoi_agent_guard import jcs
    s = receipt.bind_settlement(r, "tx:0xabc123")
    bad = copy.deepcopy(s)
    bad["authority_ref"] = "sha256:" + "11" * 32
    bad["settlement_receipt_ref"] = jcs.ref({k: v for k, v in bad.items() if k != "settlement_receipt_ref"})
    ok, reasons = verify_settlement(env, r, bad, g.ledger.snapshot())
    assert not ok


# --- default path stays byte-identical -----------------------------------

def test_without_identity_no_authority_anywhere(tmp_path):
    priv, pub = keys.generate_keypair()
    env = mandate.issue_mandate(payer="payer-1", cap="1000", human_priv=priv, now=NOW)
    g, r = _allow(env, priv, tmp_path)
    assert "authority_ref" not in r
    ok, reasons = verify_decision(env, r, g.ledger.snapshot())
    assert ok, reasons
    s = receipt.bind_settlement(r, "tx:0xabc123")
    assert "authority_ref" not in s
    ok, reasons = verify_settlement(env, r, s, g.ledger.snapshot())
    assert ok, reasons
