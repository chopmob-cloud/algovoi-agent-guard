"""T6/T7 semantics: the two properties Arjun's vectors separate, pinned.

T6 (replay and privacy): execution replay prevention (a duplicate charge_id is
refused against the executor's committed effects) and revocation retry
idempotence (a revoked mandate refuses a new charge, and retrying never adds a
second effect) are DISTINCT mechanisms and are reported separately.

T7 (uncertain evidence): the ledger-fault DENY is a runtime fail-closed pin. The
offline verifier must not fabricate justification for it; it refuses to certify a
DENY it cannot recompute rather than pretending the envelope caused the refusal.
"""
from datetime import datetime, timezone

import pytest

from algovoi_agent_guard import intent, keys, mandate
from algovoi_agent_guard.guard import Guard
from algovoi_agent_guard.ledger import Ledger, LedgerError
from algovoi_agent_guard.verify import verify_decision

NOW = datetime(2026, 11, 23, 8, 0, 0, tzinfo=timezone.utc)
AGENT = "sha256:" + "b3" * 32
EXPIRES = "2026-11-23T09:00:00Z"


def _rig(tmp_path, **kw):
    priv, pub = keys.generate_keypair()
    base = dict(payer="payer-1", cap="1000", payee="vendor-1",
                max_per_charge="250", human_priv=priv, now=NOW)
    base.update(kw)
    env = mandate.issue_mandate(**base)
    lg = Ledger(tmp_path / "l.jsonl")
    g = Guard(env, lg, AGENT, now_fn=lambda: NOW)
    return priv, env, lg, g


def _intent(env, cid, amount=100):
    return intent.make_intent(charge_id=cid, mandate_ref=env["mandate_ref"],
                              payee="vendor-1", amount=amount, at=NOW)


def _decide(g, priv, i):
    return g.decide(i, intent.approve(g._gref("ALLOW"), i, priv, EXPIRES))


# --- T6: replay prevention and revocation idempotence are independent -------

def test_replay_prevention_is_the_executor_property(tmp_path):
    # A duplicate charge_id is refused against the executor's committed effects.
    priv, env, lg, g = _rig(tmp_path)
    assert _decide(g, priv, _intent(env, "c1"))["verdict"] == "ALLOW"
    r = _decide(g, priv, _intent(env, "c1"))
    assert r["verdict"] == "DENY"
    assert any("replay" in x for x in r["reasons"])
    assert len(lg.entries) == 1  # the replay attempt added no second effect


def test_revocation_idempotence_is_the_receiver_property(tmp_path):
    # A revoked mandate refuses a NEW charge; retrying never commits a second effect.
    priv, env, lg, g = _rig(tmp_path)
    g.set_envelope(mandate.revoke(env, priv))
    r = _decide(g, priv, _intent(env, "c-new"))
    assert r["verdict"] == "DENY"
    assert any("revoked" in x for x in r["reasons"])
    assert _decide(g, priv, _intent(env, "c-new"))["verdict"] == "DENY"  # retry
    assert not lg.has_charge("c-new")  # count effects, not attempts


def test_replay_and_revocation_are_distinct_mechanisms(tmp_path):
    # The same guard refuses a replay with a replay reason and a revoked mandate
    # with a revocation reason: two properties, reported separately.
    priv, env, lg, g = _rig(tmp_path)
    assert _decide(g, priv, _intent(env, "c1"))["verdict"] == "ALLOW"
    r_replay = _decide(g, priv, _intent(env, "c1"))
    g.set_envelope(mandate.revoke(env, priv))
    r_revoked = _decide(g, priv, _intent(env, "c2"))
    assert any("replay" in x for x in r_replay["reasons"])
    assert any("revoked" in x for x in r_revoked["reasons"])
    assert r_replay["reasons"] != r_revoked["reasons"]


# --- T7: the ledger-fault DENY is a runtime pin, not an offline claim -------

def test_ledger_fault_deny_is_final_and_uncommitted(tmp_path, monkeypatch):
    priv, env, lg, g = _rig(tmp_path)
    i = _intent(env, "c-fault")

    def boom(*a, **k):
        raise LedgerError("simulated append failure")

    monkeypatch.setattr(lg, "append", boom)
    r = _decide(g, priv, i)
    assert r["verdict"] == "DENY"
    assert any(x.startswith("ledger:") for x in r["reasons"])
    assert not lg.has_charge("c-fault")  # fail closed: nothing committed


def test_verifier_does_not_fabricate_justification_for_a_fault_deny(tmp_path, monkeypatch):
    # The fault DENY exists only at runtime. The offline verifier cannot recompute
    # it, so it must refuse to certify the receipt rather than claim the envelope
    # justifies a DENY. This pins the honesty of the runtime-pin caveat.
    priv, env, lg, g = _rig(tmp_path)
    i = _intent(env, "c-fault")

    def boom(*a, **k):
        raise LedgerError("simulated append failure")

    monkeypatch.setattr(lg, "append", boom)
    r = _decide(g, priv, i)
    assert r["verdict"] == "DENY"
    ok, reasons = verify_decision(env, r, lg.snapshot())
    assert not ok, "a runtime fault DENY must not be certified as offline-recomputable"
