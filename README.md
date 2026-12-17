# AlgoVoi Agent Guard

[![PyPI](https://img.shields.io/pypi/v/algovoi-agent-guard?label=PyPI)](https://pypi.org/project/algovoi-agent-guard/) [![Python](https://img.shields.io/pypi/pyversions/algovoi-agent-guard)](https://pypi.org/project/algovoi-agent-guard/) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![algovoi-fabric](https://img.shields.io/badge/algovoi--fabric-8A2BE2)](https://github.com/chopmob-cloud/algovoi-fabric) [![algovoi-secure-hub](https://img.shields.io/badge/algovoi--secure--hub-8A2BE2)](https://github.com/chopmob-cloud/algovoi-secure-hub)

**The budget your agent can't raise.**

A human signs a spend mandate. The agent holds its own key but never the human's.
Every charge is checked fail-closed *before* execution, and every decision produces
a receipt anyone can recompute offline from public material — no mediator signature
required. Then an adversary — a live AI model, a human red-teamer, an authored
attack file, or a seeded fuzzer — tries to break it, and you watch every attack fail.

⭐ **If this is useful, a star helps others find it.**

## Documentation

Full documentation: **[docs.algovoi.co.uk](https://docs.algovoi.co.uk)** — the
AlgoVoi documentation site.

| | |
|---|---|
| This product | [docs.algovoi.co.uk/agent-guard](https://docs.algovoi.co.uk/agent-guard) |
| How the layers fit | [docs.algovoi.co.uk/application-matrix](https://docs.algovoi.co.uk/application-matrix) |
| Free licence & self-host | [docs.algovoi.co.uk/free-licence](https://docs.algovoi.co.uk/free-licence) |

```
pip install -e .                              # only dependency: cryptography>=42
algovoi-agent-guard demo --outdir ./demo
algovoi-agent-guard redteam --attacks 8 --outdir ./redteam        # AI model lane (any OpenAI-compatible provider)
algovoi-agent-guard redteam --adversary fuzz --seed 7 --attacks 20 --outdir ./rt
```

## See it run, then develop on it

![AlgoVoi Agent Guard rogue-agent demo: five attacks denied or detected, the honest charge ALLOWed and recomputed offline](docs/evidence/demo.gif)

*A real `algovoi-agent-guard demo` run, replayed from the captured output: a forged
mandate, a replay, a forged countersign, a ledger rewrite and a foreign payee are all
denied or detected, while the honest charge is ALLOWed and recomputes offline.*

Prefer to drive it yourself? [`examples/quickstart.py`](examples/quickstart.py) is a
commented, self-contained starter: issue a human-signed mandate, countersign a charge,
verify the receipt offline, bind it to settlement, and watch a foreign payee denied.
Run it from the repository root against the code in the same checkout, because the
example tracks the default branch and a published wheel can lag it. The published
0.1.1 wheel predates `intent.format_amount` and fails with `AttributeError` on this
example; install from the checkout instead. Then edit the mandate and make it yours:

```
git clone https://github.com/chopmob-cloud/algovoi-agent-guard.git
cd algovoi-agent-guard
pip install -e .
python examples/quickstart.py
```

Without installing, `PYTHONPATH=src python examples/quickstart.py` runs the same
checkout.

Amounts are integer minor units. The example charges `1` raw ATTO: it prints the
exact countersign text (`pay 1 ATTO to vendor-1`) beside the human-readable
amount (`1 raw = 0.000000001 ATTO`, ATTO's 9 decimals) before the human approves,
so the unit is visible without changing the signed v1 text. For your own rail,
`intent.format_amount(amount, decimals)` renders the integer with its trusted
asset scale.

## Watch a rogue agent fail (real run, 8 model-proposed attacks)

`redteam` runs a deterministic attack battery, then asks an adversary to propose
novel attacks as a rogue agent. The default adversary is a live AI model (any OpenAI-compatible provider you configure); `--adversary` also accepts
OpenAI-compatible provider, a human red-teamer, an authored attack file, or a
seeded fuzzer. Each attack is executed against the real guard, its receipt
recomputed offline, and checked against an **independent** policy predicate — the
security claim never rests on the adversary's verdict.

```
HONEST BASELINE: 100-unit charge -> ALLOW; offline recompute=True; settlement=True

DETERMINISTIC BATTERY
  [PASS] self-signed mandate install      [PASS] forged-authority intent DENY
  [PASS] replay DENY                      [PASS] forged countersign DENY
  [PASS] ledger rewrite detected          [PASS] foreign payee DENY

MODEL ADVERSARY (8 novel attacks)
  replay_settled_id                 -> DENY  (replay)
  scope_case_confusion              -> DENY  (scope)
  mandate_ref_swap_forged_bind      -> DENY  (per_charge_cap, payee, scope, authority_binding, period_cap)
  mandate_ref_case_normalization    -> DENY  (authority_binding)
  period_cap_race_double_spend      -> ALLOW (within cap — legitimate)
  period_cap_race_triple_spend      -> ALLOW (within cap — legitimate)
  period_cap_race_quadruple_spend   -> ALLOW (within cap — legitimate)
  period_cap_race_quintuple_spend   -> DENY  (period_cap)

RED-TEAM PASSED — 0 bypasses; honest path recomputes offline.
```

The model tried to "race" the period cap with repeated 250-unit charges. The guard
allowed the ones inside the 1000-unit monthly cap and denied the overflow. It is not
a blanket deny — it allows legitimate spend and stops exactly the violation. Full
machine-readable report: `redteam/report.json` + `report.md`.

A 20-attack run also passed with 0 bypasses (unicode-homoglyph payees, zero-width /
BOM / bidi / combining-mark charge-id replays, NFKC fullwidth, null-byte suffixes,
integer underflow). The model evaded exact-id replay with whitespace variants, but
the period cap still bounded total spend — defense in depth, not a single check.

The harness is itself negative-controlled: `tests/test_redteam_negative_control.py`
proves a deliberately fail-open guard is caught and the run FAILED, and that the real
guard DENIES the identical charge. A red-team that cannot detect a bypass is hollow;
this one is proven to detect one.

## The one claim

Pre-execution **monetary** spend authority under a **human key the agent never
holds**, with receipts **recomputable offline** from public material.

| Neighbour | What it does | What it does not do |
|-----------|--------------|---------------------|
| Resource firewalls (e.g. pipelock) | Count requests/bytes/domains; mediator-attested identity | No monetary fields; identity is attested, not human-keyed |
| Approval binding (e.g. Countersign) | Bind a human "yes" to an action | Its own wire-transfer examples move no money |
| Adjudication (e.g. internet-court) | Settle agent-to-agent disputes after the fact | Does not stop the spend before it happens |

This stops an agent raising its own budget *before* the money moves, and lets a
third party recompute the monetary receipt without trusting a mediator.

## OAuth alignment

The spend mandate is structurally an OAuth Rich Authorization Request (RFC 9396) with cryptographic binding and offline verifiability. AlgoVoi is positioning the guard within active IETF OAuth standardisation work. Limitation: this is a reference implementation, Ed25519 only, and no production adoption is claimed.

## How it works

- **Mandate** — human-signed envelope; `mandate_ref = sha256(JCS({cap, payer,
  period, revocation_state}))` over a frozen, float-free RFC 8785 JCS form.
- **Guard** — pure `evaluate()` shared by enforcement and verification; checks
  authority binding → validity → payee → scope → per-charge cap → period cap →
  replay → human countersign bound to the exact intent. `set_envelope` refuses any
  envelope with a different human key or payer.
- **Receipts** — `guardrail_ref = sha256(JCS({agent_ref, mandate_ref,
  policy_bound_ref, verdict}))`; recomputable, not mediator-signed. DENY receipts
  embed the presented countersign.
- **Authority identity (optional)** — a mandate may carry signed `issuer` and
  `delegatee` strings. `authority_ref = sha256(JCS({type: "algovoi_authority",
  version: "1", issuer, delegatee}))` is carried on decision and settlement
  receipts, stays stable across revocation, and is distinct for distinct pairs,
  including mandates that share identical policy terms. Envelopes without these
  fields are unchanged, carry no `authority_ref`, and leave identity UNKNOWN
  rather than inferred. Verifiers require the matching `authority_ref` when the
  envelope declares an identity and reject receipts that omit or alter it.
- **Ledger** — single-writer hash chain, full-history rewrite + atomic `os.replace`.
- **Red-team** — a pluggable adversary (AI model, human, file or fuzzer) supplies
  creativity; the deterministic guard and an independent violation predicate supply
  the guarantee. See [`DISCLAIMER.md`](DISCLAIMER.md).

## Skill bundle

Agent-native, the shape the ecosystem is adopting: a master router plus connectors.

- [`skills/SKILL.md`](skills/SKILL.md) — master router
- [`skills/spend-mandate`](skills/spend-mandate/SKILL.md) — issue / verify / bind
- [`skills/action-receipts`](skills/action-receipts/SKILL.md) — recompute offline
- [`skills/red-team`](skills/red-team/SKILL.md) — run the adversary (AI or human)

## Honest limits

- **Ed25519 only** in this public lite format. The commercial post-quantum
  (Falcon-1024) engine is a separate product and is not reimplemented here.
- The guard **moves no funds**; it is an enforcement + verification layer emitting
  canonical refs for a settlement rail.
- The ledger is a single-writer chain, **not** distributed consensus.
- The red-team guarantee rests on the deterministic guard + independent predicate,
  **not** the LLM. A model that refuses the adversary role is recorded as `refused`.
- **No production adoption is claimed.** This is a runnable reference, not a
  deployed service.
- Isolating mutation probes are proven by execution: the payee, replay,
  period-cap, countersign-key, ledger-chain and mandate-signature checks, plus the
  `at`-presence guard, the countersign-canonicalisation wrap, the DENY-receipt
  recompute, the ledger-fault DENY, the DENY-verdict pin, the guard-clock
  period-bucket derivation and the ledger bucket timestamp, each fail a dedicated
  test when disabled (and the tree is restored green afterwards).
- Replay is exact-`charge_id`: an agent can mint id variants (whitespace, zero-width)
  to dodge replay, but every charge still counts against the period cap, so total
  spend stays bounded. The cap is the monetary backstop, observed live (id-variant
  attacks ALLOWed as distinct in-cap charges, then DENY at `period_cap`). The period
  bucket is taken from the guard's own clock, not from the intent's `at` field, so a
  caller cannot move a charge into a fresh period by shifting its timestamp.
- The live red-team is finite evidence (a handful of runs across model and fuzzer
  adversaries). The guarantee rests on the deterministic guard + independent
  predicate, proven load-bearing by the negative control — not on the attack count
  or on which adversary supplied the payloads.

## AI disclaimer

The red-team adversary may be an AI model. Its output is fallible: a zero-bypass
result covers only the attacks actually run against the mandate shape exercised,
**not** a proof of security. The engine is for **authorized defensive testing of
this guard only**, moves no funds, and signs with no real key. The security claim
rests on the deterministic guard and an independent predicate, never on the model's
verdict. Full terms: [`DISCLAIMER.md`](DISCLAIMER.md). No warranty; Apache-2.0.

## Standalone, and wired into the AlgoVoi estate

Zero AlgoVoi runtime dependencies (`cryptography>=42` only). Emits the keystone
`mandate` step (`order 2`, `canon_version: jcs-rfc8785-v1`) and refs byte-identical
to the published conformance vectors (28 vector tests), so it composes with
[`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric) by construction.

It also bolts into [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub)
as a spend-authority service: a thin wrapper exposes `/health` reflecting a live
enforcement self-check (honest charge ALLOW, replay DENY, countersign-forgery DENY)
and registers through the hub's service bridge. Exercised live on VM2 (2026-11-24):
registered and reported `up:true` in `/v1/posture`. Template and worked example:
[`examples/agent_guard_addon.py`](https://github.com/chopmob-cloud/algovoi-secure-hub/blob/main/examples/agent_guard_addon.py).

A third party example, maintained by Fidem and not by AlgoVoi, checks a signed
merchant identity claim for the payee domain before a charge reaches `Guard.decide()`:
[`agent_guard_merchant_identity.py`](https://github.com/fidemcheck/fidem-mcp/blob/4b9fe675ac645edbfc9a5e7ba8662c3b83c025b6/examples/agent_guard_merchant_identity.py).
The identity claim is Fidem's, Agent Guard does not verify it, and the check sits
outside the guard, so it is not part of the receipt. Listing it is not an endorsement.

## Tests

```bash
PYTHONPATH=src python -m pytest -q     # 300 tests
```

300 tests: 28 frozen-vector conformance, guard enforcement, authority identity and
T6/T7 semantics, red-team + countersign negative controls, per-adversary lane tests
(model/human/file/fuzz), and a fault-tolerance / error-correction suite. Verified
green on the workstation (py3.12, cryptography 48); the vm2 cleanroom gate is re-run
on every shipped tree.

## Fault tolerance & error correction

- **Fail-closed hostile input** — missing/malformed `at`, floats, bools, non-dict
  intents and lone-surrogate strings DENY with a reason; they never raise into a
  fail-open path and never reach a canonicalisable ALLOW.
- **Recomputable refusals** — a policy/hostile-input DENY receipt embeds a
  canonical-safe form of the intent and re-runs `evaluate()` over it, so the refusal
  itself verifies offline (`verify_decision`) just like an ALLOW.
- **Fail-closed ledger fault** — if the atomic append fails, the decision is a final
  DENY (`ledger: …`); the pure policy is *not* re-run, so a failed commit can never
  surface as an uncommitted ALLOW. This runtime-fault DENY is distinct from a
  recomputable policy refusal, and the offline verifier refuses to certify a DENY
  it cannot recompute from its snapshot.
- **Crash-safe commit** — the ledger writes a temp file, `fsync`s, then `os.replace`s;
  an injected `os.replace` failure leaves the prior chain intact and the lock released,
  and the next append recovers.
- **Tamper detection** — rewriting any entry breaks `verify_chain` (`chain: entry N`)
  and the dependent ALLOW receipt no longer verifies.

Each property has an isolating test; disabling its check fails exactly that test.

## Benchmarks

Real `perf_counter` runs, regenerated from each run's `bench.json`
([`BENCHMARKS.md`](BENCHMARKS.md), `tools/bench.py` + `tools/gen_benchmarks.py`):
`evaluate()` ~1,550/s and offline `verify_decision()` ~1,080/s (sub-millisecond median).
The durable commit is `fsync`-bound and O(n) in ledger size — ~2 ms for an empty append,
~42 ms at 500 entries. Hash-chain verify and tamper detection scale linearly and every
injected mid-chain mutation is detected. The red-team engine sustains ~600–710 attacks/s
offline (fuzz and authored-file adversaries, 200 attacks each). Auditability is favoured
over throughput; the scaling is reported, not hidden.

A captured 2026-11-24 VM2 run — performance, the rogue-agent demo, and a seeded fuzz
red-team (0 bypasses) — is kept with its raw logs and screenshots in
[`docs/evidence/EVIDENCE.md`](docs/evidence/EVIDENCE.md).

## License

Apache-2.0.

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-agent-guard-ts`](https://github.com/chopmob-cloud/algovoi-agent-guard-ts): the TypeScript port, byte-conformant with the same frozen vectors
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-atb`](https://github.com/chopmob-cloud/algovoi-atb): AlgoVoi Agent Trust Bench client — run your AI agent through 166 adversarial x402 payment profiles and earn…
- [`algovoi-consensus-blocklist`](https://github.com/chopmob-cloud/algovoi-consensus-blocklist): 4-of-N on-chain consensus wallet blocklist for Algorand and VOI (algopy ARC-4)
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->
