"""VATE crosswalk: cumulative spend across distinct operations.

A REVIEWER of the VATE discussion draft (Verifiable-Agent-Trust-Envelope,
issue #2, comment on `main` @ 174fc2e) reported that VATE bounds each admission
against `policy.max_amount` but never aggregates spend *across* receipts, so an
agent that varies the operation id can split a purchase into unlimited
individually-admissible charges: 10 x USD 24.50 under a USD 25.00 policy
executed USD 245.00.

This example runs the same shapes through AlgoVoi Agent Guard and shows where
that bound actually sits when the authority is a human-signed spend mandate:

  1. the window and the aggregation key are fixed by the deployment, not by the
     request: the period cap sums every committed charge in the window the
     intent names (monthly / daily / weekly / yearly) from the guard's
     append-only ledger, so the bound is a property of the ledger, not of a
     single request. In the deployment this example models, one ledger serves
     one mandate (the entry binds the mandate inside `guardrail_ref`, and the
     receipt carries `mandate_ref`), so the aggregation key is mandate plus
     window. One shared ledger across several mandates is bounded more
     conservatively: the cap is shared between them;
  2. the cumulative state is *evidenced*, not assumed: every receipt carries the
     ledger head, and a third party recomputes the period total from the
     append-only, hash-chained ledger and re-derives the verdict offline;
  3. the bound does not depend on the human paying attention. The approver in
     this run is deliberately permissive: the human key countersigns every
     charge the agent proposes. Total spend still stops at the cap.

What this does NOT claim: the guard requires a human-key countersign per charge,
so it is not VATE's autonomous-verifier case. It shows what a cumulative
constraint looks like when it is enforced by the authority (mandate_ref + period
+ ledger) rather than re-evaluated per request, and it shows the receipt shape
that makes the consumed budget auditable.

Run it (no arguments, no network, no funds move):

    python examples/vate_cumulative_cap.py

Exit code 0 means every scenario met its expected verdicts and every receipt
recomputed offline.
"""
from __future__ import annotations

import tempfile
from datetime import datetime, timezone

from algovoi_agent_guard import (
    Guard, Ledger, guardrail_ref, policy_bound_ref, verify_chain, verify_decision,
    intent, keys, mandate,
)

# Fixed clock: deterministic output. Production uses datetime.now(timezone.utc).
NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
EXPIRES = "2026-11-29T13:00:00Z"
AGENT_REF = "sha256:" + "b3" * 32

# VATE's reported fixture: policy max_amount USD 25.00, purchase USD 24.50.
CAP_MINOR = "2500"          # USD 25.00 total budget, minor units (cents)
PER_CHARGE_MINOR = "2500"   # same ceiling per single charge
AMOUNT = 2450               # USD 24.50
PAYEE = "vendor-1"


class Scenario:
    """One admission run against a fresh mandate, ledger and guard."""

    def __init__(self, label: str, *, reopen_each: bool = False, cap: str = CAP_MINOR):
        self.label = label
        self.reopen_each = reopen_each
        self.cap = cap
        self.human_priv, human_pub = keys.generate_keypair()
        self.env = mandate.issue_mandate(
            payer="0x00000000000000000000000000000000DEADBEEF",
            cap=cap, period="monthly", payee=PAYEE,
            max_per_charge=PER_CHARGE_MINOR, human_priv=self.human_priv, now=NOW,
        )
        self.allow_ref = guardrail_ref(
            agent_ref=AGENT_REF, mandate_ref_=self.env["mandate_ref"],
            policy_bound_ref=policy_bound_ref(self.env), verdict="ALLOW",
        )
        self.tmp = tempfile.TemporaryDirectory()
        self.path = f"{self.tmp.name}/ledger.jsonl"
        self.ledger = Ledger(self.path)
        self.guard = Guard(self.env, self.ledger, AGENT_REF, now_fn=lambda: NOW)
        self.verdicts = []
        self.reasons = []
        self.executed = 0
        self.period_totals = []
        self.receipts = []

    def charge(self, charge_id: str, amount: int = AMOUNT):
        if self.reopen_each and self.verdicts:
            # Restart: a new process would rebuild guard and ledger from disk.
            self.ledger = Ledger(self.path)
            self.guard = Guard(self.env, self.ledger, AGENT_REF, now_fn=lambda: NOW)
        i = intent.make_intent(
            charge_id=charge_id, mandate_ref=self.env["mandate_ref"],
            payee=PAYEE, amount=amount, at=NOW,
        )
        # Deliberately permissive approver: the human key signs whatever is asked.
        approval = intent.approve(self.allow_ref, i, self.human_priv, EXPIRES)
        r = self.guard.decide(i, approval)
        # Verify this receipt offline, against the ledger as the decision saw it.
        ok, why = verify_decision(self.env, r, self.ledger.snapshot())
        if not ok:
            raise AssertionError(f"{self.label}: receipt did not recompute: {why}")
        self.receipts.append(r)
        self.verdicts.append(r["verdict"])
        self.reasons.append(r["reasons"])
        total = self.ledger.period_total(NOW.strftime("%Y-%m"))
        self.period_totals.append(total)
        if r["verdict"] == "ALLOW":
            self.executed += amount
        return r

    def close(self):
        ok, why = verify_chain(self.ledger.entries)
        if not ok:
            raise AssertionError(f"{self.label}: ledger chain does not verify: {why}")
        self.tmp.cleanup()


def run(label, ids, *, reopen_each=False, amount=AMOUNT, cap=CAP_MINOR):
    s = Scenario(label, reopen_each=reopen_each, cap=cap)
    try:
        for cid in ids:
            s.charge(cid, amount)
    finally:
        s.close()
    return s


def summarise(s: Scenario) -> str:
    allowed = s.verdicts.count("ALLOW")
    denied = s.verdicts.count("DENY")
    tail = s.reasons[-1] if s.reasons and s.reasons[-1] else []
    return (f"{s.label}\n"
            f"   verdicts      {allowed} ALLOW / {denied} DENY   "
            f"executed USD {s.executed / 100:.2f}  (cap USD {int(s.cap) / 100:.2f})\n"
            f"   last refusal  {tail}\n"
            f"   period total  {s.period_totals} (minor units, recomputed from the ledger)")


def main() -> int:
    n = 10
    print("VATE crosswalk - cumulative spend under one mandate\n"
          f"mandate cap USD {int(CAP_MINOR) / 100:.2f} / month, per-charge ceiling "
          f"USD {int(PER_CHARGE_MINOR) / 100:.2f}, charge USD {AMOUNT / 100:.2f}\n")

    # 1. VATE case 1: 10 distinct orders, new request id + operation id each time.
    s1 = run("1) 10 distinct operations, new ids each time",
             [f"charge-s-{i}" for i in range(n)])
    print(summarise(s1))
    assert s1.verdicts[0] == "ALLOW", s1.reasons[0]
    assert s1.verdicts.count("ALLOW") == 1, s1.verdicts
    assert all("policy: period_cap" in r for r in s1.reasons[1:]), s1.reasons
    assert s1.executed == AMOUNT, s1.executed

    # 2. VATE case 2: same, with the verifier restarted (ledger reopened) between
    #    every admission, so nothing is carried in process memory.
    s2 = run("2) same, ledger reopened between every admission",
             [f"charge-r-{i}" for i in range(n)], reopen_each=True)
    print("\n" + summarise(s2))
    assert s2.verdicts[0] == "ALLOW", s2.reasons[0]
    assert s2.verdicts.count("ALLOW") == 1, s2.verdicts
    assert all("policy: period_cap" in r for r in s2.reasons[1:]), s2.reasons
    assert s2.executed == AMOUNT, s2.executed

    # 3a. VATE case 3: SAME payload order id, new operation id each time.
    #     The guard has no order_id field; the charge_id is the only fencing key,
    #     so with a fresh charge_id the cap - not replay - is what stops it.
    s3a = run("3a) same order, new charge_id each time (cap binds, not replay)",
              [f"order-same:op-{i}" for i in range(n)])
    print("\n" + summarise(s3a))
    assert s3a.verdicts.count("ALLOW") == 1, s3a.verdicts
    assert all("policy: period_cap" in r for r in s3a.reasons[1:]), s3a.reasons
    assert s3a.executed == AMOUNT, s3a.executed

    # 3b. Same order id as the charge_id: the payload id acts as the fencing key.
    #     Small amount so the replay refusal is the only reason it is refused.
    s3b = run("3b) same order, charge_id = order_id (replay binds)",
              ["order-same"] * 4, amount=800)
    print("\n" + summarise(s3b))
    assert s3b.verdicts.count("ALLOW") == 1, s3b.verdicts
    assert all(r == ["policy: replay"] for r in s3b.reasons[1:]), s3b.reasons
    assert s3b.executed == 800, s3b.executed

    # 4. Control: same operation id repeated in one process -> replay.
    s4 = run("4) control: same charge_id repeated", ["charge-same"] * 3, amount=800)
    print("\n" + summarise(s4))
    assert s4.verdicts == ["ALLOW", "DENY", "DENY"], s4.verdicts
    assert all(r == ["policy: replay"] for r in s4.reasons[1:]), s4.reasons

    # 5. Control: same charge_id after a restart -> replay from durable state.
    s5 = run("5) control: same charge_id after restart", ["charge-x", "charge-x"],
             reopen_each=True, amount=800)
    print("\n" + summarise(s5))
    assert s5.verdicts == ["ALLOW", "DENY"], s5.verdicts
    assert s5.reasons[1] == ["policy: replay"], s5.reasons

    # 6. Negative control: the guard is not a blanket deny. Smaller charges are
    #    allowed up to the cap and denied only at the overflow.
    s6 = run("6) negative control: 4 x USD 8.00 under the same cap",
             [f"charge-m-{i}" for i in range(4)], amount=800)
    print("\n" + summarise(s6))
    assert s6.verdicts == ["ALLOW", "ALLOW", "ALLOW", "DENY"], s6.verdicts
    assert s6.executed == 2400, s6.executed
    assert "policy: period_cap" in s6.reasons[3], s6.reasons

    # 7. Second negative control: raise the budget (a NEW human-signed mandate,
    #    which the agent cannot produce) and the same 10 charges all pass. That
    #    is VATE's reported USD 245.00, and it shows the bound is the mandate,
    #    not the guard's per-request logic.
    s7 = run("7) control: same 10 charges under a USD 245.00 mandate",
             [f"charge-b-{i}" for i in range(n)], cap="24500")
    print("\n" + summarise(s7))
    assert s7.verdicts == ["ALLOW"] * n, s7.verdicts
    assert s7.executed == 24500, s7.executed

    print("\nOK - every scenario matched its expected verdicts, every decision "
          "receipt recomputed offline from public material, and every ledger "
          "chain verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())