# OWASP coverage and RAPTOR-derived practices — implementation plan

Status: Waves 1–5 complete (updated 2026-12-20, baseline PR #132). All P0–P3 infrastructure (`OW-0` through `OW-11`), host-evaluated oracles O1–O9, 18 observable catalogue properties (`properties-11`), negative controls (`testdata/controls/`), 53 labelled corpus entries (`testdata/corpus/`), CVE/JAR intake (`tekmerion intake`), `OW-3` Ariadne sanitizer vertex cut, `OW-10` scorecard routing + optional second verifier consensus, and benchmark orchestration (`bench-run`, `bench-report`, `bench-score`, `bench-spec`) are implemented and confirmed on held-out JVM pilots across Waves 1–5. Next phase is whole-library empirical evaluation (20-library Mythos benchmark; see `docs/PRE_BENCHMARK_PLAN.md` and `docs/BENCHMARK_PLAN.md`). See `docs/SOLUTION_AUDIT.md` for audit history.

Tekmerion is a defensive research harness: it confirms security defects in
open-source JVM libraries with reproducible, source-grounded evidence so that
maintainers can fix them. This plan widens the set of vulnerability classes the
harness can confirm, and adopts a few methods from [RAPTOR](https://github.com/gadievron/raptor)
(MIT; reviewed at `/opt/src/raptor`, commit `fa9345d9a`) that close gaps named in
`docs/SOLUTION_AUDIT.md`.

It keeps every evidence-first rule intact: separate defect / reachability /
reproduction / novelty axes, citations inside supplied excerpts, host-evaluated
assertions (never the harness's own report), and independent validation. It
continues the [Recon → Hunt → Validate plan](RESEARCH_HARNESS_IMPLEMENTATION_PLAN.md)
and the SAST-as-unit-selector direction. Increment ids use the prefix `OW-`.

This document is a roadmap of harness infrastructure. It deliberately does not
contain exploit payloads, gadget chains, or a catalogue of vulnerable releases
to attack; concrete pilot targets are chosen one at a time inside each
increment, from public advisories, and recorded there.

## 1. Baseline

On `main` (PRs #26–#34):

- Property catalogue `tekmerion-property-catalogue-2` drives Recon, Hunt,
  experiment and export. A new property is catalogue data plus a harness — no
  prompt, context or decision-rule change was needed for the second type.
- Confirmed end-to-end on held-out pre-fix releases: two `file-confinement`
  pilots and one `command-execution` pilot (about USD 0.12 per chain).
- One experiment oracle: host-side `Observe` of `/case` and `/tmp` after the
  worker exits ("nothing exists outside the confinement directory").
- Sandbox: loopback-only networking, read-only system and target, resource
  limits verified by a capability probe.

Gaps that limit OWASP breadth (see `docs/SOLUTION_AUDIT.md`):

| Gap | Effect |
|---|---|
| One oracle (filesystem listing) | Classes whose effect is a disclosure, a request, an evaluated value or an accepted forgery cannot be observed. |
| Hand-written harnesses | Each class costs a manual harness (generated harnesses are RH-T4, still open). |
| Recon ranks only by reachability to an effect call | Weaker discovery than taint-aware SAST. |
| No sanitizer model | Reachable-but-guarded sinks are still paid for in Hunt. |
| No labelled corpus | No precision/recall per property; no evidence for which change helps. |
| Prompts only *state* that source is untrusted | Target source reaches models without structural quarantine. |
| Hunt context mostly single-class | Helper classes (validation, encoding) are missed. |

## 2. Coverage unit

A **property family** is the unit of OWASP coverage: one catalogue entry plus
the pieces below. A family is *covered* only once every piece exists and one
held-out pilot reached `confirmed`.

| Piece | Where | Notes |
|---|---|---|
| Boundary, invariant, mechanism keys, questions | `catalogue.json` (exists) | Versioned, original wording. |
| Effect (sink) call set | `effect_calls` (exists) | JDK and common-library APIs. |
| Lower-trust source hints | project `research_scope` (exists) + optional catalogue defaults (OW-0) | e.g. archive-entry or attribute getters. |
| Known-safe calls | `sanitizers` (OW-3) | Used by the sanitizer cut; never a proof of safety. |
| SAST rule ids | `sast_rules` (OW-2) | CodeQL/Semgrep rule id → property. |
| Oracle | `oracle` (OW-1) | One of the oracle families in §4. |
| Harness template | `internal/experiment/templates/<oracle>` (OW-6) | Parameterized, not free-form code. |
| Negative control | `testdata/controls/<property>/` (OW-4) | Safe variant; must stay `held` / not `confirmed`. |
| CVE exemplars | `exemplars` (OW-7) | Hypothesis → evidence → verdict chains, original wording. |

**Evidence classes.** A family whose effect cannot be observed in a bounded
experiment may still be catalogued, but its candidates stay at most
`needs_validation` with a `static_only` class. They are reported separately and
never counted as confirmed coverage.

## 3. OWASP map for JVM libraries

Categories follow OWASP Top 10:2025 (OW-0 pins the exact revision). CWE ids are
the key; the OWASP label is for reporting. "Library fit" is how often the class
is a defect in a reusable library rather than in an application. The oracle
column points at §4.

| OWASP | Property id | CWE | Oracle | Library fit | Wave |
|---|---|---|---|---|---|
| A05 Injection | `command-execution` ✅ | 78, 88 | O1 | high | done |
| A01 Access control | `file-confinement` ✅ (write path) | 22, 59 | O1 | high | done |
| A01 Access control | `file-read-confinement` ✅ | 22, 73 | O2 | high | done (Wave 1) |
| A05 / A02 | `xml-external-entity` ✅ | 611, 776 | O2, O3, O7 | high | done (Wave 1) |
| A08 Integrity | `unsafe-deserialization` ✅ | 502 | O4, O1 | high | done (Wave 1) |
| A05 Injection | `expression-injection` ✅ | 917, 94, 1336 | O4 | high | done (Wave 2) |
| A01 (SSRF) | `outbound-request` ✅ | 918, 441 | O3 | high | done (Wave 2) |
| A10 Resource | `resource-exhaustion` ✅ | 400, 1333, 674, 770 | O7 | high | done (Wave 2) |
| A05 Injection | `query-injection` ✅ (SQL) | 89, 943 | O5c | medium | done (Wave 3) |
| A05 Injection | `ldap-filter-injection` ✅ | 90 | O5d | medium | done (Wave 3; held-out pilot Kerby CVE-2023-25613 confirmed) |
| A05 Injection | `xpath-injection` ✅ | 643 | O5e | medium | oracle + catalogue + control done; no exemplar, held-out pilot deferred (no public Java CVE) |
| A05 Injection | `markup-injection` ✅ | 79, 116 | O5a | medium | done (Wave 3) |
| A09 Logging | `log-and-header-injection` ✅ | 117, 93, 113 | O5b | medium | done (Wave 3) |
| A04 Crypto | `trust-verification` ✅ (TLS + JWS/JWT) | 295, 297, 347 | O6 | medium | done (Wave 3) |
| A07 Authentication | `credential-check` ✅ | 287, 290, 208 | O6 / static | low | done (acceptance; held-out pilot deferred) |
| A04 Crypto | `crypto-misuse` ✅ | 327, 328, 330, 338 | O8 `crypto-output` | medium | done (Wave 4; pilot Spring Security CVE-2019-3795 confirmed, held-out by exemplar ablation) |
| A01 | `open-redirect` ✅ | 601 | O5f | low | done (Wave 4; held-out pilot Shiro CVE-2023-46750 confirmed) |
| A01 Access control | `property-path-reflection` ✅ | 470, 913, 915, 284 | O9 `object-exposure` | medium | done (Wave 5; benchmark commons-beanutils CVE-2025-48734) |
| A06 Insecure design | — | — | Recon "negative space" (OW-11) | — | leads only (OW-11 done); oracle-backed coverage 4 |
| A03 Supply chain | — | — | out of scope (SCA) — see §8 | — | — |

Waves are ordered by (library fit) × (oracle reuse) ÷ (new infrastructure).
Wave 1 needs one new oracle (O2) plus the evaluation sentinel (O4); wave 2 adds
the loopback listener (O3) and measurement (O7); wave 3 adds in-sandbox services
and reference parsers (O5, O6).

Pilot targets are selected per increment (OW-4) from public advisories with a
fix commit, in the same held-out pre-fix / post-fix-as-correction pattern as the
existing pilots. They are not listed here.

## 4. Oracle families

An oracle is trusted host code that decides `property_violated` / `property_held`
from observations collected after the worker exits. Harness output only
classifies exceptions, as today. Each oracle is generic over properties and is
chosen by the catalogue `oracle` field.

| Id | Oracle | Observation | Assertion | New infrastructure |
|---|---|---|---|---|
| O1 | Filesystem escape (exists) | `/case`, `/tmp` listing | nothing outside the confinement dir | none |
| O2 | Canary disclosure | promoted target output; random per-case canary files mounted read-only outside the jail | canary content never appears in output (raw / Base64 / URL-encoded) | per-case canaries; host-side search |
| O3 | Loopback listener | a host-supervised listener in the worker's net namespace logging connections | no connection whose destination is derived from case input | small listener in the same bwrap namespace; never routes off loopback |
| O4 | Evaluation sentinel | marker produced by a sentinel on the harness classpath | sentinel not triggered; evaluated value absent | sentinel classes shipped with the template; nonce per case |
| O5 | Structural parse | captured output (HTML, log text, headers, query result, returned URL) | reference parser finds no injected element / line / row / host | host-side reference parsers; in-sandbox H2/SQLite canary row |
| O6 | Forgery acceptance | API verdict on a forged artifact (loopback TLS, token, signature) | forged artifact rejected | forged-artifact generators; reuses O3 |
| O7 | Bounded measurement | wall/CPU/peak-memory per case at sizes n, 2n, 4n | growth within the declared bound; a limit kill alone is not a violation | repeated cases; scaling decision rules (ties into the Jazzer note) |
| O8 | Crypto output (`crypto-output`) | target outputs on oracle-planted inputs: ciphertext of a period-16 plaintext, digest of a random secret, token draws per generator | no repeated 16-byte ciphertext block, no identical ciphertext of the same plaintext, no unsalted MD5/SHA-1 of the secret, no draw sequence shared by two generators or predicted by `java.util.Random` LCG state recovery (≥64 bits) | host-side decoders and LCG brute force (≤2^22 per start); faces without an observable trace stay evidence class `static_only`, capped at `needs_validation` |
| O9 | Object exposure (`object-exposure`) | the runtime class name of the object a lower-trust property path resolved to, printed by the harness (chain ending `.getClass().getName()`) | a path resolves only to the bean's data types; violated when it reaches a Class, ClassLoader (any subtype), ProtectionDomain, Module, Thread, Runtime or MethodHandles | host-side class-name check; the fixed introspector suppresses the property so nothing resolves and the oracle holds |

Every oracle keeps today's three-case shape: a normal input that holds, a
candidate input, and a corrected-variant control that holds. OW-1 adds
oracle-level tests where a deliberately weak fixture violates the assertion and
its negative control holds.

## 5. Practices adopted from RAPTOR

Only methods, rules and data shapes are adopted. RAPTOR's decision layer,
binary/fuzzing/Frida/SCA stacks and architecture are not. Provenance rules are
in §9.

| # | Practice | RAPTOR location | Tekmerion use | Increment |
|---|---|---|---|---|
| R1 | Java CodeQL queries + Semgrep taint rules | `engine/codeql/queries/java`, `engine/semgrep/rules/*` | SARIF producers for the SAST selector | OW-2 |
| R2 | Sanitizer catalogue + vertex cut | `core/dataflow/known_safe_calls.py` | remove known-safe nodes from the graph, re-ask reachability; no model call | OW-3 |
| R3 | Labelled corpus, FP categories, metrics as PR exit criteria, pivot gate | `core/dataflow/corpus/`, `corpus_metrics.py` | per-property precision/recall; each change reports its delta | OW-4 |
| R4 | GHSA fix-commit harvesting | `core/dataflow/ghsa_harvester.py` | advisories with fix commits → (pre-fix, post-fix) pairs for pilots and controls | OW-4 |
| R5 | Negative controls | `engine/negative_controls/*` | one safe fixture per property; must stay `held` | OW-4 |
| R6 | Prompt envelope (nonce, datamarking, slots, markup stripping) | `core/security/prompt_envelope.py` | quarantine untrusted blocks sent to models | OW-5 |
| R7 | Mechanical disqualifiers / consistency checks | `docs/validation.md` C, D, F | test/example code, privilege tautology, required chaining, hedging, no-impact; verdict↔evidence contradiction checks | OW-8 |
| R8 | `dormant` / `dark` statuses | `docs/audit.md` | `dormant`: real defect not reachable from public API (reopened on graph change); `dark`: no oracle/tool can check it | OW-8 |
| R9 | Checker synthesis with dual control (KNighter) | `docs/audit.md` | from a confirmed finding, generate a rule that must match pre-fix and must not match the fix or the control; sweep → variant units | OW-9 |
| R10 | CWE strategies with CVE exemplars | `core/llm/cwe_strategies/strategies/*.yml` | per-property exemplars in the Hunt prompt | OW-7 |
| R11 | Model scorecard (Wilson bound, shadow rate) | `core/llm/scorecard` | route a decision class to a cheaper model only after a Wilson-95% miss-rate bound < 5% on corpus labels; keep a 5% shadow rate | OW-10 |
| R12 | Multi-model consensus → lower status | `core/llm/semantic_entropy.py` | optional second verifier; disagreement without mechanical evidence → `needs_validation` | OW-10 |
| R13 | "Architectural negative space" | `docs/audit.md` open discovery | Recon questions about controls that should exist but do not (A06) | OW-11 |

## 6. Increments

Each is one PR (or a short stack), keeps `go test -race ./...` green, adds
offline tests. Paid model runs happen only in pilot steps under an explicit
budget.

### OW-0 — scope pinning and catalogue schema 3
Pin the OWASP revision and CWE ids in `internal/recon/owasp.json` (labels only).
Catalogue `tekmerion-property-catalogue-3` adds optional `cwe`, `owasp`,
`oracle`, `sanitizers`, `sast_rules`, `exemplars`, `default_sources`,
`evidence_class`. Existing versions and unit identities stay unchanged (new
fields stay out of `canonicalUnit`). Export shows CWE/OWASP labels and an OWASP
coverage table (covered / catalogued / static-only / out of scope).
Acceptance: identity-stability test for both existing properties; plexus-utils
export shows `CWE-78 / A05`.

### OW-1 — pluggable oracle interface
`internal/experiment/oracle`: `Oracle{ Prepare(case); Assess(obs) (Outcome, Evidence) }`.
Move today's filesystem check to `O1` with no behaviour change. Spec `oracle`
field defaults to the property's catalogue oracle; a mismatch is rejected like a
property mismatch. Implement O2 and O4 here; O3/O5/O6/O7 in their waves. Add
per-oracle capability-probe checks.
Acceptance: replayed existing experiments give identical outcomes through O1;
synthetic fixtures violate and hold under O2 and O4.

### OW-2 — SARIF ingest and SAST unit selector (shape A)
`internal/sast`: strict, bounded SARIF 2.1.0 reader →
`Finding{tool, rule, location, message, flows[]}`. Map rules via `sast_rules`;
unmapped rules become gaps. Location → unit: select a Recon unit when an Ariadne
witness path crosses the sink `path:line`; findings unreachable from the public
API become `dormant` units (OW-8), never silently dropped. `hunt -sast FILE`
plans selected units first and records SARIF provenance; the flow becomes an
extra Hunt witness. Vendor only mapped rules under `third_party/raptor-rules/`
with the MIT notice and source commit.
Acceptance: CodeQL Java on the command-execution pilot selects the known unit;
Hunt → experiment → validate reproduces the earlier `confirmed`.
Third-party producers (2026-12-13): a rule id not in any `sast_rules` maps
by CWE — rule property tags (`external/cwe/cwe-078`, `CWE-78: …`), rule
relationships and result `taxa` into a CWE taxonomy, or a `cwe` property —
to every property whose `cwe` lists it (CWE-22 → both confinement
properties; a catalogue rule id still wins). `hunt -sast` reads the file
leniently: a result with no location or no rule/CWE id is recorded in the
provenance (`skipped_results`) instead of failing the file; `file:` uris and
percent-escapes are normalized. `tekmerion sast-map -sarif FILE` reports,
offline, the properties a file maps to (one `hunt -sast` wave each), the
unmapped rules and the skipped results — the intake step for an external
analyser's findings (benchmark arm M).

### OW-3 — sanitizer cut on the Ariadne graph
Catalogue `sanitizers` per property (exact selectors, e.g. normalize+containment
pairs, secure-processing feature setters, input-filter installation, prepared
statements). Ask Ariadne for source→effect reachability with sanitizer nodes
excluded; if the contract lacks an exclusion filter, add it as a versioned
Ariadne contract change (counterpart PR), not a post-filter. Result is a ranking
signal and a recorded gap, never a "safe" close.
Acceptance: on a corrected variant, the fixed entry ranks below the vulnerable
one; corpus delta reported.

### OW-4 — corpus, negative controls, calibration
`internal/corpus` + `testdata/corpus/`: one entry per (target, revision,
property, unit) with a label (`true_positive`, `false_positive` + `fp_category`
from a closed set, `unknown`) and provenance. Seed with the three confirmed
pilots. `corpus-harvest`: GHSA database (git clone, no token), Maven ecosystem,
catalogued CWEs, fix-commit reference → candidate pilot pairs (output is a
selection list; nothing builds automatically). Negative controls per property
under `testdata/controls/<property>/` must end `held`. `corpus-metrics`:
per-property precision/recall, FP-category shares, cost per confirmed finding;
selector/prompt/oracle PRs must report a delta; pivot away from an FP category
under 10% of FPs. This is RH-T1b calibration on labelled data.
Acceptance: metrics reproducible offline from stored runs; harvester lists the
known pilots among candidates.

### OW-5 — prompt envelope for untrusted content
`internal/llm/envelope`: per-call random nonce tags around every source excerpt,
doc snippet, harness output and SARIF message; datamarking inside blocks;
identifiers passed in named JSON slots, never interpolated into prose; control
chars escaped; Markdown/HTML/data-URI markup stripped; untrusted content only in
the user role. New revisions `recon-2`, `hunt-7`, `validate-4`; envelope bytes
are part of the recorded request, so replay stays exact. Add an injection
regression fixture (a source comment telling the model to return `no_candidate`
or cite outside excerpts) that the strict validators must reject.
Acceptance: injection fixture does not change the replayed decision; existing
replay tests pass on the new revisions.

### OW-6 — generated harnesses from oracle templates
Per-oracle Java templates with typed holes (API call expression, inputs,
configuration). Hunt's `experiment` proposal fills the holes as structured
fields, not free code. Host code compiles the filled template against the
prepared classpath in the sandbox, as today. Keeps the fail-before / hold-after
control shape. This closes the RH-T4 follow-up.
Acceptance: a generated harness reproduces one existing pilot that currently
uses a hand-written harness, with an identical outcome.

#### OW-6 design (2026-12-02)
All four hand-written pilot harnesses (zt-zip unpack/unwrap, plexus-archiver,
plexus-utils) share one skeleton: materialise the case input, construct and
configure the target object, make one public API call, catch any throwable and
print the `tekmerion-harness-result-1` line naming the invoked method. They
differ only in three typed holes:

| Hole | Values (closed vocabulary, no free code) |
|---|---|
| `input` | `archive-file` (one-entry ZIP written inside the case dir), `archive-bytes` (InputStream over an in-memory ZIP), `string` (the case argument itself) |
| `setup` | constructor of a named class plus up to 8 setter calls; each argument is a value token: `$DEST`, `$INPUT`, `$ARG`, a quoted string literal, a boolean/int literal, `null`, or `identity(<interface>#<method>)` for a single-method String→String mapper |
| `call` | one method on the configured object or a static method of a named class, arguments as value tokens |

Every class, constructor and method named in a hole must resolve to an exact
entry of the prepared source index (build-verified binding), so a spec cannot
name code that is not in the target. The generator renders one Java file from
the per-oracle template; host code compiles and runs it in the sandbox exactly
as a checked-in harness today, and records the structured spec and the
rendered source as evidence. The fail-before / hold-after control shape is
unchanged (cases and corrected patch stay in the experiment spec).

Increments:
- **OW-6a — operator-authored structured spec.** `experiment.json` may carry
  `harness_template` (oracle, input, setup, call) instead of a Java file.
  Acceptance (from the plan): the generated harness reproduces the
  plexus-archiver zip slip and the plexus-utils command execution pilots with
  outcomes identical to their hand-written harnesses (free, local).
- **OW-6b — Hunt proposes the structured spec.** The candidate's free-text
  `experiment` gains a structured `harness` proposal validated against the
  same index (prompt revision bump); experiment can run from it without an
  operator-written harness. Acceptance: one paid Hunt on a pilot unit yields a
  spec that reproduces with the same outcome.

  OW-6b implemented: the harness template type moved to `internal/harness`
  (imported by both hunt and experiment; no import cycle). A Hunt candidate may
  carry an optional `harness` template; Hunt checks its structure at parse time
  (it has the context, not the whole index), and an experiment spec with
  `harness_from: "candidate"` renders that proposal against the prepared index
  at experiment time. Prompt revision hunt-10 describes the optional harness and
  its value-token vocabulary. Remaining for the acceptance: one paid Hunt that
  proposes a harness reproducing a pilot.

### OW-7 — per-property exemplars in Hunt
Add `exemplars` (hypothesis → evidence → verdict, original wording) per property
to the Hunt context, bounded by the existing byte/method caps.
Acceptance: corpus delta shows no regression; added context stays within caps.

### OW-8 — `dormant` / `dark` statuses and validate disqualifiers
Add coverage statuses `dormant` (real defect, unreachable from the public API;
reopened when the graph changes) and `dark` (no oracle/tool can check it).
Add mechanical disqualifier checks to `decide` (`tekmerion-decision-rules-4`):
test/example location (reachability-aware), privilege tautology, required
chaining, hedging language, no security impact; plus contradiction checks
(a reproduced effect with a `refuted` verdict, etc.). These narrow, never widen,
an accepted finding.
Acceptance: fixtures for each disqualifier; a `dormant` unit becomes a candidate
when a later graph makes the sink reachable.

OW-8a implemented (decision-rules-4, 2026-12-02): `decide` runs disqualifiers
that only narrow a would-be `confirmed` label and never touch a rejected or
needs_validation one. Hard disqualifiers reject (root cause in test/example
code — reachability-aware, skipped when static evidence reached the sink; a
claim stating no security impact); soft disqualifiers cap at
`needs_validation` (privilege tautology, required chaining, hedging language).
Fired names are recorded in the decision's `disqualifiers` and reason.
Fixtures cover each.

OW-8b-1 implemented (decision-rules-5, 2026-12-03): cross-axis contradiction
checks. Every contradiction is recorded in the decision's `contradictions`
(on any label, as audit data) and shown in the export review; the ones that
undermine a would-be `confirmed` label cap it at `needs_validation`:
static axis proved no path from every public entry (`not_found`) while the
harness reproduced the effect (a dormant defect until a public-API path is
shown); recorded experiment and fresh replay disagree definitely; a
`supported` verdict that still lists unresolved facts; a supported claim
citing the reproduction when it was not reproduced, or a candidate case whose
assertion held. A refutation despite a reproduced effect is recorded only
(rule 1 already rejects). Never widens a label.

OW-8b-2 implemented (2026-12-03): `dormant` SAST sinks (mapped, reached by
no public-API unit) are reported by export as before; `hunt -sast FILE
-reopen PRIOR_HUNT_STATE` compares against an earlier `-sast` Hunt run of the
same property and records, in the SAST provenance, each prior dormant sink
(matched by rule, path and line) that a planned unit of the current Recon
graph now covers as `reopened` with its units — those units are selected for
the wave, so a dormant sink becomes a candidate once a later graph makes it
reachable. Export reports `dark` coverage (with a gap) when the run's
property is `static_only`, names no oracle, or names one the experiment
runner does not implement. Coverage units in state keep their status
vocabulary; dormant/dark are report-level statuses.

### OW-9 — checker synthesis for variant hunting
From a confirmed finding, generate a CodeQL/Semgrep rule validated by dual
control (must match the pre-fix code, must not match the fix or the negative
control), then sweep the prepared tree; matches become units for variant
hunting, feeding OW-2's selector.
Acceptance: a rule generated from one confirmed pilot matches its pre-fix code
and not its fix.

### OW-10 — scorecard and optional second verifier
Scorecard keyed by `(model, property, oracle)`; trust a cheaper route for a
class only after a Wilson-95% miss-rate bound below 5% on corpus labels, with a
5% shadow rate. Optional second Validate verifier; disagreement without
mechanical evidence resolves to `needs_validation`.
Acceptance: scorecard math unit-tested; shadow sampling deterministic under a
seed.

### OW-11 — architectural negative-space Recon (A06)
Add Recon questions about controls that should exist but do not. Output is
`dark`/`dormant` leads, never a confirmed finding on its own.
Acceptance: leads are exported separately and never counted as coverage.

OW-11 implemented (recon-3, 2026-12-03): the property's catalogue
`negative_space` questions enter the Recon context as
`negative_space_questions` (part of the context identity). The model may
answer with optional `negative_space_leads` (≤64): `question` verbatim,
supplied `entry_id`, `status` `dormant` (cited place appears to lack the
control; citations required) or `dark` (context cannot show it), bounded
`observation`; at most one per question and entry. Leads never enter the
coverage projection; the Recon architecture report and the export show them
in their own section (`negative_space_leads` in report.json). The prompt also
stops hard-coding file-confinement in the coverage instruction. Recon states
from recon-2 fail the prompt check with the new binary; regenerate them
(offline Recon is free). Feeding leads into Hunt context is a follow-up.

Live check (2026-12-03, Sonnet, plexus-utils, 8 entries): recon-3 failed
validation twice (the model paraphrased user declarations in principals/inputs
as user_declared and used an undefined origin "source"); a free replay of the
same answer with those facts fixed accepted 4 valid leads. recon-4 states the
allowed origins (model_inferred with citations; user_declared verbatim, in any
group) and the validator names the offending origin/text. recon-4 live run:
accepted on the first attempt ($0.15), 3 leads on Commandline.execute — quoting
and argv-list `dark` (getShellCommandline/Shell bodies are outside the Recon
context, which is where CVE-2017-1000487 lives), executable allow-list
`dormant` (cited execute() body); coverage identical to offline.

Leads reach Hunt (hunt-13, 2026-12-03): each Hunt unit context carries its
entry's leads as `negative_space_leads` (question, status, observation;
Recon's path citations dropped, since Hunt cites excerpt ids), removed from
`recon_observations`. The prompt says to use them to choose what to examine
and settle them against the wider Hunt excerpts as source-review checks;
a lead is never cited, never a condition or fact, never a candidate alone.

## 7. Sequencing and dependencies

```
OW-0 ─┬─ OW-1 ─┬─ OW-6 (templates)
      │        └─ waves 1–3 oracles (O2/O4 → O3/O7 → O5/O6)
      ├─ OW-2 ── OW-9 (variant hunting)
      ├─ OW-3
      └─ OW-4 ─── OW-5, OW-7, OW-8, OW-10 (each reports a corpus delta)
OW-11 last (depends on OW-8 statuses).
```

OW-0, OW-1 and OW-4 are the critical path: schema, oracle interface and the
corpus that lets every later change prove it helped. Each wave then ships one
property family end-to-end (catalogue → oracle → template → control → pilot)
before the next.

## 8. Non-goals

- RAPTOR's Claude Code decision layer. Tekmerion's deterministic Go pipeline is
  the design, not a limitation.
- Binary analysis, fuzzing beyond the existing Jazzer note, Frida, web scanning.
- Supply-chain / dependency scanning (A03): that is SCA, a different tool shape.
- Copying RAPTOR's corpus samples (OWASP Benchmark, WebGoat, etc.): several carry
  GPL or other terms. Adopt the method; build the corpus from GHSA pairs.
- Any change that lets the harness report `confirmed` without a host-observed
  security effect and an independent `supported` validation.

## 9. Provenance and licensing

RAPTOR is MIT. Any vendored artifact (CodeQL queries, Semgrep rules) keeps its
upstream header, lands under `third_party/raptor-rules/` with a `NOTICE` naming
the source repository and commit, and is listed in the repository's third-party
notices. Only rules mapped to a catalogued property are vendored. Methods and
data shapes (sanitizer cut, corpus metrics, disqualifiers, prompt envelope) are
re-implemented in Go from the public description; no substantial source or
prompt text is copied, matching the approach taken with the Cloudflare
security-audit practices already cited in `catalogue.json`.

## 10. Acceptance for the whole plan

- The OWASP coverage table in the export is generated from the catalogue, not
  hand-maintained.
- At least wave 1 (`file-read-confinement`, `xml-external-entity`,
  `unsafe-deserialization`) is confirmed end-to-end on held-out pilots, each
  with a negative control that stays `held`.
- Every selector/prompt/oracle change since OW-4 has a recorded corpus delta.
- Unknown real-world recall stays explicitly unknown; the harness certifies
  nothing as secure.

## 11. Prioritized execution backlog (2026-12-03 audit)

Added from the 2026-12-03 solution audit (`docs/SOLUTION_AUDIT.md`) to focus next
increments on closing real coverage and wiring gaps before adding further
meta-infrastructure:

### P0 — Harness generalization + Wave 1 catalogue, oracles and negative controls ✅ (completed 2026-12-03)
1. **Complete `internal/harness` for static APIs and O2/O4 oracles (OW-6c):** ✅ Done (`Setup.Static`, `Setup.Factory`, `raw-file`/`raw-bytes`/`base64-bytes`/`sentinel-bytes`, `Call.PrintResult`, `{"ref":"nonce"}`, `hunt-14`). OW-6b acceptance also confirmed on `plexus-utils` (`validate-ow6b` → `confirmed`).
2. **Harden O2/O4 oracles and ship Wave 1 property families:** ✅ Done — O2 hardened for URL-encoded disclosures and promoted files; O4 ships embedded `EvaluationSentinel.java` compiled onto `/sentinel` (`javac` or `jdk.compiler`); `catalogue.json` (`properties-3`) covers `file-read-confinement`, `xml-external-entity`, and `unsafe-deserialization` with negative controls under `testdata/controls/` and all three confirmed end-to-end on real held-out pilots (`dom4j 2.1.0`, `handlebars.java 4.5.1`, `logback 1.1.11`; see `docs/pilots/export-wave1-owasp-metrics.md`).

### P1 — Output reliability, corpus scale and module wiring ✅ (completed 2026-12-03)
3. **Provider-side `json_schema` in `internal/openrouter/client.go`:** ✅ Done (`llm.Request.ResponseSchema`, `use_json_schema` on Recon/Hunt/Validate model configs, stage schemas in `internal/{recon,hunt,validate}/schema.go` including claim-ID enum pinning in Validate; stale timeout error string fixed; local validators remain authoritative).
4. **Corpus growth (`OW-4`):** ✅ Done (`internal/corpus/harvest.go` + `tekmerion corpus-harvest -advisories DIR` for local `github/advisory-database` OSV checkouts; `testdata/corpus/` expanded to 20 labelled entries across all 5 catalogued properties and multiple FP categories).
5. **CLI/pipeline wiring for `internal/semgrep` and `internal/checker` (`OW-9`):** ✅ Done (`sast.MarshalSARIF`, `tekmerion semgrep`, `tekmerion sweep` with dual-control validation, and `tekmerion hunt -semgrep-rules` feeding the OW-2 SAST selector directly).

### P2 — Decision robustness, CLI hygiene and documentation sync ✅ (completed 2026-12-03)
6. **Harden mechanical disqualifiers (`internal/validate/decide.go`):** ✅ Done (word-boundary matching, deterministic phrase ordering, and per-clause negation window rejecting false hits such as `"not by design"`, `"without any pre-planted symlink"`, and `"not informational only"`).
7. **CLI refactor, tests and doc sync:** ✅ Done (`cmd/tekmerion` split across `main.go`, `pipeline.go`, `ledger.go`, `tools.go` with shared `loadBudget`/`loadModelStage`/`optionalOpenRouter` helpers and CLI unit tests in `tools_test.go`; stale timeout error message fixed; `README.md` and `docs/OWASP_COVERAGE_PLAN.md` synchronized).

### P3 — Corpus-gated and post-Wave-1 work ✅ (implemented 2026-12-05)
8. **`OW-3` Ariadne sanitizer cut:** ✅ Done — catalogued `sanitizers` in `catalogue.json` (`properties-4`), hash-verified graph vertex cut in `internal/ariadne/sanitizer_cut.go` (`LoadVerifiedGraph`, `ReachableWithout`, `SanitizerCutRoots`), and Recon ranking/gap integration (`Entry.SanitizerCut` ranks guarded entries below unguarded ones without closing them as safe).
9. **Wave 2 oracles/properties (O3 loopback listener, O7 bounded measurement) and CVE/JAR intake:** ✅ Done — implemented O3 (`internal/experiment/o3.go`, private-netns 127.0.0.1 listener + `{"ref":"endpoint"}` harness token) and O7 (`internal/experiment/o7.go`, host `Rusage` CPU/RSS + wall-time scaling exponent decision rules where a limit kill alone is never a violation); added `expression-injection`, `outbound-request`, and `resource-exhaustion` to `catalogue.json` with negative controls under `testdata/controls/` and real-Java tests (`wave2_controls_test.go`); implemented `internal/intake` + `tekmerion intake` (`tekmerion-intake-1`, `tekmerion-cve-package-1`, `discovery` / `confirm_cve` / `confirm_and_find_variants`, binary-to-source bytecode correspondence checks, and stage-separated budgets).
10. **Scorecard routing in `gateway` and optional second verifier (`OW-10`):** ✅ Done — `gateway.ExecuteRouted` + `RoutePolicy` / `RoutingRecord` (`internal/gateway/routing.go`) wired with Wilson-bound cheap-model selection and deterministic shadow sampling, `tekmerion scorecard -observe-*` persistence, and optional second verifier consensus (`validate-2`, `decideConsensus`, `-second-model` / `-second-replay` / `-scorecard` / `-cheap-model` in `cmdValidate`) that strictly narrows disagreements to `needs_validation` or `rejected`.

### Intake follow-up (live check 2026-12-05)

A free live check of `tekmerion intake` on real artifacts (Maven Central `commons-text` 1.8/1.9/1.12.0 and `snakeyaml` 1.30/1.31 against TM1 rebuilds) found:

- **Correspondence fixed:** byte-level class comparison rated the genuine published 1.9 JAR `conflicting` with a rebuild of the same commit, exactly like the wrong 1.8 JAR, so it could not tell versions apart. Intake now falls back to a normalized structural comparison (`internal/intake/classfile.go`: class header, non-synthetic members, referenced members and string constants, with javac idioms such as synthetic `$values`/`lambda$`, `getClass`↔`requireNonNull` null checks, covariant JDK return types and the anonymous-class `final` flag normalized) and records the new, weaker status `structure_matched` with an explicit gap. Results: published 1.9 and 1.30 → `structure_matched`; 1.8, 1.12.0 and 1.31 → `conflicting`; the published pre-fix JAR against the corrected build differs in exactly the patched classes (`StringLookupFactory`; `LoaderOptions`, `Composer`). The reason now counts all conflicts, and `matched_classes` is always recorded.
- **Confirmation stage wired into Hunt (CVE-1):** `tekmerion intake -out DIR` now stores the patch (`fix.patch`, bound by `patch_sha256`) and the verified TM1 build hash (`prepared_manifest_sha256`). `tekmerion hunt -intake DIR` (goal `confirm_cve` or `confirm_and_find_variants`) refuses a Recon run on another build, reads the patch's pre-fix changed lines, selects the planned units whose entry or witness-path source contains one (the `-sast` selector), uses the intake's `confirmation` budget, and records `intake` provenance (CVE, package and patch hashes, correspondence, changed/unreached lines, gaps) in the Hunt manifest. The patch only steers selection; it is not shown to the model. Offline on real data: snakeyaml 1.30 + CVE-2022-25857 fix selects 2 of 771 units, including the unit Wave 2 confirmed; commons-text 1.9 + Text4Shell fix selects **none** — the fix edits `StringLookupFactory.addDefaultStringLookups` (lookup registration at construction), which lies on no entry→sink witness path, so the changed lines are recorded as unreached with a coverage-boundary gap.
- **Caller selection tier (CVE-2):** when the direct tier selects no unit, `hunt -intake` falls back to a second tier labelled `patched-method-caller-class`. It resolves the build-verified methods enclosing the unreached changed lines, walks their callers up the hash-verified Ariadne graph (`ariadne.MethodCallers`, method-level reverse graph) in *class hops* — a same-class caller costs no hop, so constructor/overload delegation stays one step — and selects the planned units whose entry or witness path crosses a class of the nearest ring (≤3 hops) that selects any unit. The patched methods' own classes are ring 0 and never select. Provenance (`intake.caller_tier`) records the patched methods with their direct callers, every ring walked (classes, method count, units), the selecting hop, lines in no indexed method (`unresolved`) and gaps; `intake.direct_unit_ids` keeps the direct tier apart from the union in `selected_unit_ids`. It is a fallback only: when a patched line already lies on a unit's path, the caller tier does not run (recorded as a gap), so a precise selection is never diluted. Offline on real data: commons-text 1.9 + Text4Shell fix now selects 16 units at 2 hops (`StringLookupFactory.addDefaultStringLookups` ← `InterpolatorStringLookup.<init>` (1) ← … `StringSubstitutor` (2)); the first max-units wave includes unit `6b5052fdc302` (`StringSubstitutor#replace(String)`), which Wave 2 confirmed. snakeyaml 1.30 is unchanged (2 direct units, caller tier skipped).
- **Experiment from intake (CVE-3):** `tekmerion intake -out DIR` now also stores the supplied reproducer (`reproducer/<name>`, bound by `reproducer_sha256`, name in `reproducer_name`; `intake.LoadReproducer`). An experiment spec may take `harness_from: "intake"` (the reproducer runs unchanged as the harness, mode `intake-reproducer`) and/or `correction: {"from": "intake", ...}` (the intake's `fix.patch` builds the corrected control variant); `tekmerion experiment -intake DIR` supplies both, checked against the CVE package hashes. Start refuses an intake for another prepared build, property or a non-confirmation goal, and a Hunt run selected by a different intake. The experiment manifest records `intake` provenance (CVE, package, reproducer and patch hashes, `hunt_selection`: `intake` when the Hunt run was selected by this intake's patch, otherwise `independent` with a gap that reproduction then confirms the CVE's behaviour on the build, not that the candidate is its root cause); the experiment report shows it. The host-side oracle, never the reproducer's own output, decides each case. Real check (no model calls): commons-text 1.9 Text4Shell intake + Wave 2 candidate `fe060638` (independent Hunt) → **reproduced**: the reproducer violated the loopback-listener oracle on the original build and both controls held on the build corrected by the intake's patch; `validate -print-context` accepts the run. An intake-selected Hunt with that candidate needs a paid Hunt (replay requires outputs for every unit of the wave, and `-intake` excludes `-unit`).
- **Variant hunting and export (CVE-4):** `tekmerion hunt -intake DIR -variants -confirmed VALIDATION_STATE -variant-sarif FILE` is the `variant_hunting` stage of a `confirm_and_find_variants` intake, with the intake's separate `variant_hunting` budget. It is gated on confirmation: the validation state must carry a decision labelled `confirmed`, for an experiment fed from the same intake package (`experiment -intake`) on the same prepared build. Variant leads are SARIF from a dual-control-validated checker (`tekmerion sweep`) or a Semgrep rule written from the fix; every finding counts whatever its rule id, the units they fall inside are planned, the confirmed candidate's own units are excluded, and leads on no unit are recorded as dormant. Provenance `intake.variants` records the confirmation (validation, experiment, Hunt run, candidate, label, Hunt selection), the SARIF hash, rule ids, selected / excluded units and unreached leads. Export now carries the Hunt run's `intake` provenance (report.json `intake`, report.md "CVE intake" section: stage, patch-guided / caller-tier / variant selection, gaps) and each reproduction's experiment `intake` provenance. Also fixed: `package_sha256` included a `retrieved_at` that intake defaulted to the current time, so re-running intake changed the package hash; a defaulted timestamp is now excluded (a stated one still counts). Real check (no model calls), commons-text 1.9 Text4Shell: `sweep` with pattern `\.openStream\(\)|getEngineByName\(|InetAddress\.getBy`, pre-fix `UrlStringLookup.java`, the patched `StringLookupFactory.java` as fix and `UrlEncoderStringLookup.java` as control finds exactly the three lookups the fix disables (DNS, Script, URL); the experiment on the `confirm_and_find_variants` intake reproduced; the gate refuses an offline validation (`needs_validation`) and an old-protocol Wave 2 validation. **Live e2e (2026-12-05, $0.12):** paid validation of that experiment — GLM 5.3 failed twice (answer left in the reasoning channel, $0.099), Gemini 3.8 Flash **confirmed** ($0.020; verifier supported, fresh replay reproduced) — opened the gate: `hunt -intake -variants` planned 15 units (all 16 URL-lookup units minus the confirmed `6b5052fdc302`), recorded the DNS and Script leads as dormant (no witness path reaches them in this Recon graph), and ran under the intake's own `variant_hunting` budget (checked with a distinct 0.5 USD / 3-request budget on a re-run intake whose package hash matched). Both exports verify: the confirmed finding's reproduction shows the intake (reproducer harness, intake patch, Hunt selection independent), and the variant Hunt's report has the "CVE intake" section. States: `/opt/src/tekmerion-pilot/intake-live/cve4-e2e`.
- **Advisory-guided confirmation (CVE-5, 2026-12-13):** for the Mythos benchmark both tools get the CVE id and its published advisory text, never the fix, so `hunt -intake` must work without a patch. `tekmerion intake -out DIR` now stores each local advisory reference (`advisory/<NN>-<name>`, bound by the reference `sha256`, name in `saved_as`; `intake.LoadAdvisories`). Without `fix.patch`, the confirmation stage selects the planned units whose entry or witness-path code the advisory names (`advisory-named-code`): a class whose simple name appears in the text (score 2) or a method named as code — followed by `(`, qualified `Class.name`/`Class#name`, or camelCase, so English words never match (score 1). An advisory naming no planned unit's code selects every planned unit (`fallback_all_planned`). Provenance `intake.advisory` records the basis, source hashes, per-unit matches and scores. In every intake stage the advisory text (bounded to 16 KiB) is placed in each Hunt context as `advisory` (bound into `input_identity`) and the prompt (`hunt-15`) treats it as an unverified claim: it orients the investigation, is never citable, never a condition or fact, and never a reason for a candidate on its own; `intake.advisory_shown_sha256` records it. Export renders the advisory-guided selection. Offline check, Kerby 2.0.2 + GHSA text for CVE-2023-25613 (names only `LdapIdentityBackend`): 6 of 9 planned units selected, including `doGetIdentity` (the confirmed root cause of the earlier pilot); the 3 deferred units are entries outside that class.
- **Advisory selection ranking (2026-12-22):** the bench20 offline preflight showed the guided wave (8 units) holding a fix method for only 5/20 CVEs, measured on the units the wave actually hunted. Causes: (1) advisories name a method (`Validator.getValidDirectoryPath`, `javaScriptAttribute`) that Recon deferred, outside its 16-entry context, and only planned units were matched; (2) a class-only match (`Spark`) produced a one-unit wave; (3) with no named code the fallback ordered units by unit-id hash. Now the advisory selector also sees deferred units with source and promotes one only when the advisory names one of its methods as code (never for a class alone; coverage reason and a gap say so); scores favour the unit's own entry method (8) over a witness method (3), entry class (2) and witness class (1); the named units are followed by every remaining planned unit ordered by Recon's static call-path length to the effect call; the wave takes the selection in that order. `bench-report` counts a fix method as selected only when a Hunt triage recorded its unit. bench20 offline: 5/20 → 9/20 CVEs with a fix method in the guided wave (esapi, jte, one-java-agent, plexus-utils gained; solon is 10th of an 8-unit wave).

## 12. Wave 3 execution plan (2026-12-05)

The intake track (CVE-1..CVE-4) is complete and confirmed live. Wave 3 opens
three injection properties on one new oracle family, O5 structural parse, and
then the forgery oracle O6. One PR per increment.

**O5 contract (all three parsers).** Prepare mints a per-case marker `M`
(`tkm` + 16 lowercase hex: valid as an HTML tag/attribute name, a SQL
identifier and a log token) and passes it to the harness as one extra argument
(template ref `nonce`, as O4). The harness builds the candidate payload around
`M` and lets the target produce its output. The host-side reference parser reads
the worker stdout **minus the harness-result line** (so an exception message
echoing the payload never counts) and every promoted file under `/case` and
`/tmp` (log files). The property is violated only when `M` appears **as
structure**, never when it appears as data: escaped or quoted `M` holds. A
truncated capture with no violation is `not_evaluated`.

| Oracle | Property | Violation (reference parser) |
|---|---|---|
| `markup-structure` (O5a) | `markup-injection` (CWE-79, 116) | an HTML5 tag-open state yields a start/end tag whose name contains `M`, or an attribute whose name contains `M` (raw-text elements follow the classic "in select" mode: inside select only script switches) |
| `line-structure` (O5b) | `log-and-header-injection` (CWE-117, 93, 113) | after splitting on CR, LF, CRLF, NEL, U+2028/2029, a line begins (after spaces/tabs) with `M`: the input forged a new record/header; the worker runs with an SLF4J 1.x/2.x capture binding first on the classpath so records of the target's own logger reach stdout verbatim (`internal/experiment/logcapture.go`) |
| `query-structure` (O5c) | `query-injection` (CWE-89, 943) | a SQL lexer finds `M` in a token that is not a string literal, quoted identifier or comment: the input left the literal it was bound to |
| `filter-structure` (O5d) | `ldap-filter-injection` (CWE-90) | an RFC 4515 reader finds `M` in a filter item's attribute description or matching rule (between `(` and `=`/`~=`/`>=`/`<=`/`:=`): the input closed its assertion value and opened a new item. Values run to the first unescaped `)`, `\XX` escapes are data |
| `xpath-structure` (O5e) | `xpath-injection` (CWE-643) | an XPath lexer finds `M` in a bare token (name test, function, axis, variable, operator word) outside every string literal and `(: :)` comment: the input closed its literal. No backslash escapes; a doubled delimiter is read alike by XPath 1.0 (two adjacent literals) and 2.0+ (one quote), so no reading is version-dependent |
| `redirect-target` (O5f) | `open-redirect` (CWE-601) | every captured `Location:` line is resolved the way a browser's WHATWG URL parser would (C0/space trimmed, tab/CR/LF removed, `\` as `/`, `//host` `/\host` `\\host` scheme-relative, extra slashes after `http(s):` skipped, userinfo and port dropped, host percent-decoded) and `M` is in the resulting host: caller input chose the origin. `M` in a path, query or fragment is data; `https:host` without a slash depends on the base page's scheme and is not evaluated; `javascript:`/`data:` are left to markup-injection |

Increments:

- **W3-0 — O5 oracle family.** The three oracles above in
  `internal/experiment/o5.go`, registered in `selectOracle`, with
  table-driven parser tests (escaped/quoted/commented forms hold; breakout
  forms violate; truncation is `not_evaluated`; the harness-result line is
  ignored). No catalogue change yet.
- **W3-1 — catalogue properties-5.** ✅ Done — catalogue entries name the
  concrete O5 oracle (`markup-structure`, `line-structure`,
  `query-structure`; `knownOracles` replaces the family name
  `structural-parse`), so experiment specs default to it;
  `log-and-header-injection` maps to A09 (CWE-117 first), the other two to
  A05. Controls `SafeMarkupWriter`, `SafeRecordWriter`, `SafeQueryBuilder`;
  `wave3_controls_test.go` runs weak fixtures (incl. a CR/LF-only filter that
  misses U+2028/2029) against them under real Java.
  Original scope: `markup-injection`,
  `log-and-header-injection`, `query-injection` with boundary, invariant,
  effect calls, sanitizers, SAST rules, negative-space questions, exemplars,
  mechanism keys and OWASP mapping; negative controls under
  `testdata/controls/<property>/` and a real-Java weak-fixture-vs-control test
  per property (as `wave2_controls_test.go`).
- **W3-2 — generated harness for O5.** ✅ Done — case arguments may carry
  the placeholder `{{marker}}`; the run substitutes the per-case O5 marker
  (`OraclePlan.Marker`) into the worker argv only, so the spec records the
  placeholder and every run and replay mints its own marker. This works for
  every harness source (inline template, `harness_from: candidate`, checked-in
  harness, intake reproducer) with no template or Hunt prompt change: the
  template passes the payload as `{"arg":N}` or a materialised input. Spec
  checks: the placeholder is refused outside the O5 oracles; under O5 a
  generated harness needs it in every candidate case unless the template
  passes `{"ref":"nonce"}` itself (marker as an element/column name). Tests:
  substitution, placement validation, and a rendered template run under real
  Java (weak target violates O5a, encoding target holds, same case).
  Original scope: template support for building the
  payload around the marker, so Hunt-proposed harnesses (OW-6b) work for the
  three properties.
- **Generated harness for service sinks (2026-12-13).** ✅ A Hunt-proposed
  harness could not reproduce a sink that sends the controlled value to an
  external service (LDAP, JDBC, JNDI): with no service in the sandbox the
  target fails to connect and the oracle sees nothing; the Kerby pilot needed a
  hand-written recording proxy. Four fixes: (1) value token
  `{"recorder":"fq.Interface"}` — a `java.lang.reflect.Proxy` whose calls
  print every `CharSequence` argument as `tekmerion-recorded <method>: <arg>`
  (the prefix keeps a recorded value from starting a line) and return
  false/0/null; Hunt prompt `hunt-16` describes it and when to use it;
  (2) `call.method` inherited from a superclass outside the source index (a
  dependency) is resolved by walking super classes in the pinned classpath
  jars (`harness.ClasspathLookup`, `RenderWith`); (3) `harness_from:
  candidate` takes the first occurrence that proposed a harness, not only the
  first occurrence; (4) a template reading a case argument some case lacks
  (it would read the oracle's trailing marker instead) or, under O5, reading
  no argument that carries `{{marker}}` is refused instead of yielding a
  misleading `not_reproduced`; the prompt now says the lower-trust value is
  case argument 0. Kerby CVE-2023-25613: an inline recorder template reproduces
  like the hand harness; a `hunt-16` Hunt proposed `LdapConnection` and
  `Config` recorders itself (case-argument index 1 instead of 0, which led to
  fix 4 and the prompt note); with index 0 that proposal reproduces.
  Confirmed on main after #113 (2026-12-14, paid Sonnet `hunt-16`, $0.97):
  three candidates, all on `LdapIdentityBackend#doGetIdentity`; two carried a
  Hunt-proposed harness (an `LdapConnection` recorder, case argument 0, one
  with a `Config` recorder, one with `new Conf()`) and both reproduced under
  `harness_from: candidate` with no hand harness; the third proposed none and
  was refused as such.
- **W3-3 — held-out pilots.** Selection (2026-12-06, advisories and fix
  diffs checked): `log-and-header-injection` → Jenkins
  `support-log-formatter` 1.3 → 1.3.1 (CVE-2025-59476, fix `6ac0a7e`
  prefixes `[LF]> ` to injected lines; U+2028/NEL not handled — a variant
  lead); `query-injection` → Spring Data JPA `QueryUtils.applySorting`
  (CVE-2016-6652, fix `b8e7fec`); `markup-injection` → OWASP AntiSamy
  1.6.6.1 → 1.6.7 (CVE-2022-29577), which needed O5a to model the classic
  "in select" insertion mode (style is not raw text inside select): with the
  marker as the smuggled attribute, real 1.6.6.1 output violates and 1.6.7
  holds. Rejected: json-sanitizer CVE-2021-23899 (its contract is script
  embedding; both versions emit `<M>`), commons-email CVE-2017-9801
  (JavaMail folds the injected CRLF into a continuation line, which O5b's
  leading-whitespace trim would misread), pgjdbc CVE-2024-1597 (needs a
  server: `SimpleParameterList` is package-private), jsoup CVE-2015-6748
  (an `isValid` differential, not an output). Original scope: One public-advisory pilot per property with a
  fix commit (pre-fix target, fix as corrected control), confirmed end to end
  like Waves 1–2; corpus entries and an export metrics note.
  **Outcome (2026-12-08):** log (support-log-formatter) and markup
  (AntiSamy) confirmed end to end. **Query (Spring Data JPA 1.10.2,
  CVE-2016-6652) closed as a held-out DEFERRAL** — see W3-3q below.
  **Update (2026-12-10):** query confirmed end to end too (W3-3q), so all
  three Wave 3 O5 properties have a confirmed held-out pilot.
- **W3-3q — query-injection pilot deferral and backlog (2026-12-08).**
  Target: `testdata/pilot/spring-data-jpa-1.10.2.json` (released-jar
  recipe, recompiled `QueryUtils` only; neutral threat model — an earlier
  draft named `QueryUtils.applySorting` and leaked into Hunt prompts, so that
  run does not count). Needed Ariadne ariadne#175 (witness selection that
  avoids dispatch edges consistently with the supplied/client flags) for
  Recon to pass. Pilot artefacts (states, harness, fix patch, experiment
  spec) are in `/opt/src/tekmerion-pilot/wave3` (`*-sdj*`,
  `QueryInjectionHarness.java`, `sdj-fix.patch`, `sdj-experiment.json`);
  the offline driver already shows the oracle split (1.10.2 violates,
  1.10.3 holds). Three Sonnet Hunts over the 16 planned units ($6.91 in
  total, 0 candidates) located two walls:
  1. *Producer depth.* PR #90 brings effect-path value producers
     (`applySorting`, `toOrders`) into unit context; Hunt then saw
     `applySorting` but named the next hop as missing:
     `QueryUtils.getOrderClause` (the defective line) and
     `toJpaOrder`/`toExpressionRecursively`. **Backlog:** a bounded second
     hop (producers of tier-1 producers, ~2 each), verified offline on every
     earlier pilot (plexus, zt-zip, AntiSamy, SLF, Wave 1–2) so that no
     existing key method drops out of the 16-method unit budget, then
     tested on a NEW held-out CVE before any paid SDJ rerun (avoid tuning to
     one pilot).
  2. *Unit fit / ranking.* The CVE path enters through
     `AbstractJpaQuery.createQuery` (rank 18 of 513, outside the 16
     selected units); the selected `createCountQuery` unit correctly scoped
     sorting out of the count path. 147 entries reach `createQuery`
     directly, so effect-reach alone cannot rank it. **Backlog:** rank by a
     second signal among effect-reaching entries (e.g. whether the entry's
     witness or producers consume a declared lower-trust input type such as
     `Sort`), or a cheap model pre-ranking; no `-max-entries` widening
     tailored to this pilot.
  Resume criterion: both items implemented and passing offline on old
  pilots; then rerun SDJ recon → Hunt (`-max-units 16`, ~$3) → experiment
  (`sdj-experiment.json`) → validate → export + corpus entry.
  **CONFIRMED (2026-12-10).** Measurement showed the real cap blocker was
  neither of the two walls above: the Ariadne audit log (`ariadne_evidence`)
  took ~97.6% of the Recon context and pushed `getOrderClause` out of the
  witness. PR #99 excludes that evidence from `-max-context-bytes`; with the
  default 64 KiB cap the planned `AbstractJpaQuery#createCountQuery` unit
  then carries `QueryUtils.getOrderClause` (SLF and the other pilots
  unchanged offline). Hunt on `z-ai/glm-5.3` (`use_json_schema: true`;
  without a schema GLM answers only in the reasoning channel, which the
  client rejects) proposed a candidate citing the `String.format` splice of
  `order.getProperty()` into `ORDER BY`; experiment reproduced (a
  `LENGTH(<marker>)` sort property is spliced on 1.10.2, the 1.10.3 guard
  throws `InvalidDataAccessApiUsageException`, a benign sort holds on both);
  validate confirmed with a fresh replay; export verified. Spend ≈ $1.28.
  Corpus TP: PR #100. Sonnet Hunts had found nothing, so this pilot is also
  a model-routing data point. The two backlog items above (second producer
  hop, ranking by declared lower-trust input) stay open as general recall
  improvements, no longer as blockers for this pilot.
- **W3-4 — O6 forgery acceptance + `trust-verification`.** ✅ Oracle,
  catalogue (2026-12-08, `properties-6`; token mode `properties-7`) and held-out pilot confirmed. O6 TLS mode
  (`internal/experiment/o6.go`): Prepare mints a per-case test CA (its
  private key never leaves memory) and starts three TLS servers on 127.0.0.1
  inside the worker's private network namespace (sandbox prelude, Python
  `ssl`, the O3 pattern): `trusted` (127.0.0.1/localhost, issued by the test
  CA), `untrusted-issuer` (same hosts, issued by a rogue CA with the same
  subject name — CWE-295) and `wrong-host` (issued by the test CA for
  `tkm-<hex>.invalid` only — CWE-297). Harness arguments appended after the
  case arguments: the three `https://127.0.0.1:<port>/<token>/<role>` URLs in
  that order, then `/o6/ca.pem`. Violation = a forged server logged a
  completed handshake **and** application data (a client that finishes the
  handshake but rejects the host name afterwards and sends nothing holds). No
  connection at all is `not_evaluated`, so a control that never contacts the
  forged peer cannot pass as held. Property `trust-verification-1` (CWE 295,
  297; A04; exemplar CVE-2014-3577, Apache HttpClient host-name matching),
  negative control `testdata/controls/trust-verification/SafeTlsClient.java`;
  tests cover the certificate set, the verdict table, the real server script
  with Go clients, real Java (trust-all + permissive verifier violates both
  forged servers; the control completes the trusted exchange and is refused
  by both forged ones) and the full sandbox path. **Token mode (CWE-347,
  2026-12-08, `properties-7`):** `internal/experiment/o6_token.go` — Prepare
  also writes `/o6/tokens` (appended as the last harness argument): a per-case
  RSA public key (`rsa-public.pem`, `rsa-public.jwk.json`; private keys stay
  in memory) and five JWS tokens, `valid` (RS256), `alg-none`,
  `hs256-public-key` (HMAC keyed with the PEM bytes), `bad-signature` (valid
  signature over another payload) and `other-key` (rogue RSA key), each with
  jti `tkm-<role>-<case token>`. The harness prints
  `tekmerion-o6-accepted <jti>` only for claims the target's verification API
  returned (or `tekmerion-o6-rejected <role>`); a forged role's jti on an
  accepted line (harness-result line excluded) violates, no TLS contact and
  no token line is `not_evaluated`. This channel passes through the harness;
  the three-case shape with one harness (valid accepted, forged against the
  original and the corrected build) keeps it honest. Catalogue: CWE 347,
  effects on jjwt `JwtParser`, auth0 `JWTVerifier`, Nimbus `JWSObject` /
  `JWTProcessor`, jose4j `JwtConsumer`; sanitizer `Signature.verify`; keys
  `alg-none-accepted`, `algorithm-confusion`, `signature-not-verified`,
  `key-not-bound`. Control `SafeJwtVerifier.java`; tests: Go crypto check of
  the token set, verdict table, real Java (weak verifier violates alg-none
  and HS256 confusion, control holds on all forged tokens and accepts the
  valid one), sandbox.
  **`credential-check` LANDED (2026-12-10):** new property `credential-check-1`
  (CWE 287/290/208, A07) on a new O6-family oracle `credential-acceptance`
  (`internal/experiment/o6_credential.go`). Prepare mints one secret and five
  attempts — `correct` (the secret), `wrong` (same-length random), `empty`,
  `truncated` (the secret less its last character) and `case-fold` (letter case
  swapped) — writing the secret as `/o6cred/secret` and each attempt as
  `/o6cred/<role>.cred` ({"jti","credential"}), with the directory appended as
  the last harness argument. A verifier reports acceptance by printing
  `tekmerion-o6-accepted <jti>`; a forged role's jti on an accepted line (the
  harness-result line excluded) violates, and the three-case shape keeps a
  lying harness honest. The oracle observes acceptance (CWE-287/290); the
  CWE-208 timing face stays the static companion. Mechanism keys
  `non-constant-time-compare`, `short-circuit-compare`, `case-insensitive-compare`,
  `prefix-or-truncated-accepted`, `empty-credential-accepted`,
  `spoofable-input-trusted`, `missing-check`; sanitizers `MessageDigest.isEqual`,
  BouncyCastle `Arrays.constantTimeAreEqual`, Spring `PasswordEncoder.matches`;
  exemplar CVE-2009-3875 (non-constant-time `MessageDigest.isEqual`). Control
  `SafeCredentialChecker.java` (constant-time exact match) + corpus FP; tests:
  attempt-set check, verdict table, real Java (a case-insensitive prefix
  checker violates on empty/truncated/case-fold, control holds on all forged
  and accepts the exact secret), sandbox.
  **`credential-check` held-out pilot DEFERRED (2026-12-10):** the oracle is
  proven by construction — the checked-in weak checker (a case-insensitive
  prefix match) violates on `empty`/`truncated`/`case-fold` under a real JVM
  and the control holds — but a held-out real target that *exercises this
  oracle* is not readily available. A survey (web + the GitHub Advisory
  database) found that buildable, deterministic credential-**comparison**
  acceptance bugs (CWE-287/290, not signature) are scarce in Java libraries:
  the real "verifier accepts a forged credential" Java CVEs are JWS/JWT
  signature bypasses (CWE-347 — already the `trust-verification` pilots pac4j
  CVE-2026-29000 and Kafka CVE-2026-33557, and handled by the
  `forgery-acceptance` token oracle, not this one) or timing side channels
  (CWE-208, which this acceptance oracle deliberately does not assert), while
  the clean auth-bypass cases (CrushFTP CVE-2025-2825, WSO2, the Ruoyi-Vue-Pro
  mock-token `startsWith` trust) live in closed or large applications or in
  dev-only features. DataEase CVE-2026-46684, picked as an "A07-pure"
  candidate, turned out at v2.10.22 to be `TokenUtils.validate` gating only on
  `isBlank` + `length >= 100` before `JWT.decode()` with no signature check —
  i.e. signature-not-verified, a `trust-verification` (CWE-347) bug, not a
  credential comparison. Return point: run the held-out pilot if a buildable
  comparison-class target surfaces (candidate to probe: the Ruoyi-Vue-Pro
  mock-token prefix-trust bypass). This mirrors the AntiSamy (pilot 2) and SDJ
  query-injection (pilot 3) deferrals.
  **Pilot CONFIRMED (2026-12-08):** Java-WebSocket 1.4.1 → 1.5.0
  (CVE-2020-11050, GHSA-gw55-jm4h-x339; fix `2dbe2d3` enables endpoint
  identification in `WebSocketClient.run()`), spec
  `testdata/pilot/java-websocket-1.4.1.json` (built from source, neutral
  threat model naming only the public `WebSocketClient`/`wss://` API).
  Offline Recon ranked `WebSocketClient.run()` 2nd of 534 entries; Sonnet
  Hunt over 14 units ($1.55) proposed one candidate rooted at `run()`
  (`missing-endpoint-identification`, both the default wrap and the
  configured-socketFactory path); experiment with a checked-in harness
  (normal `trusted`, candidate `wrong-host`, corrected controls with the
  `2dbe2d3` WebSocketClient hunk) reproduced — 1.4.1 sent
  `GET …/wrong-host` over the forged session, the fix raised
  `SSLHandshakeException`; validate (Gemini 3.8 Flash, $0.03) confirmed with
  every claim supported and a fresh replay; export verified. Corpus: one TP
  and the corrected FP. Candidate pilots not run: Calcite CVE-2020-13955,
  Log4j CVE-2025-68161/CVE-2026-34477, Paho CVE-2019-11777.

Query injection into LDAP filters (CWE-90) and XPath (CWE-643) needs its own
lexers; it was deferred until the SQL parser was proven on a pilot (done
2026-12-10, W3-3q).

- **W3-5 — `ldap-filter-injection` (CWE-90, O5d).** ✅ Oracle
  `filter-structure` (`internal/experiment/o5.go`, same marker and capture
  contract as O5a–c, `{{marker}}` placeholder works unchanged); catalogue
  `properties-8` property `ldap-filter-injection-1` (A05; effects on JNDI
  `DirContext.search`, Spring `LdapTemplate`, UnboundID `LDAPConnection`,
  Apache Directory `LdapConnection`; sanitizers `LdapEncoder.filterEncode`,
  UnboundID `Filter.encodeValue`, `FilterEncoder.encodeFilterValue`;
  exemplars CVE-2023-33201, CVE-2022-45046); negative control
  `testdata/controls/ldap-filter-injection/SafeLdapFilterBuilder.java` +
  corpus FP; real-Java test: a wildcard-only escaper violates on new-item,
  OR, NOT, extensible-match and NUL-escape breakouts, the control holds.
  A separate property rather than a CWE on `query-injection`, because a
  catalogue property names one oracle and its effect calls differ. Not
  covered by the oracle: wildcard-only injection (`*` in a value changes
  matching, not structure) and DN injection. **Held-out pilot ✅ confirmed
  (2026-12-13):** Apache Kerby `ldap-backend` 2.0.2, CVE-2023-25613 (not an
  exemplar). Spec `testdata/pilot/kerby-ldap-backend-2.0.2.json` (module-only
  source build, neutral threat model). Offline recon → Hunt
  (`anthropic/claude-sonnet-5.5`, $1.03, 8 units) → 3 root candidates, one
  anchored on `LdapIdentityBackend#doGetIdentity`
  (`String.format("(&(objectclass=krb5principal)(krb5PrincipalName=%s))", …)`)
  → experiment (checked-in harness with a recording `LdapConnection` proxy,
  correction = 2.0.3 fix `a8901ed` `FilterBuilder.and/equal`): breakout
  `x)({{marker}}=*` violated, benign held, both corrected cases held →
  validate (`google/gemini-3.8-flash`, $0.03) confirmed, every claim
  supported, fresh replay reproduced; export verified. Unlike the JWT pilots,
  no model refused this class. Corpus: one TP and the corrected FP.

- **W3-6 — `xpath-injection` (CWE-643, O5e).** ✅ Oracle `xpath-structure`
  (`internal/experiment/o5.go`, same marker and capture contract as
  O5a–d): the marker is structural when it is part of a bare XPath token
  outside string literals and nested `(: :)` comments. A doubled delimiter
  needs no dialect split (unlike SQL backslashes): XPath 1.0 reads `'a''b'`
  as two adjacent literals and 2.0+ as one, and both keep every other
  character on the same side of a literal boundary. Catalogue `properties-9`
  property `xpath-injection-1` (A05; effects on JAXP `XPath.compile/evaluate`,
  dom4j `Node`/`DocumentHelper`/`DocumentFactory`, JDOM2 `XPathFactory`,
  Xalan `XPathAPI`, Saxon `XPathCompiler`, Commons `JXPathContext`;
  sanitizer ESAPI `encodeForXPath`); negative control
  `testdata/controls/xpath-injection/SafeXPathBuilder.java` (delimiter choice,
  `concat()` for values with both quote kinds, compiled by the JDK XPath 1.0
  engine) + corpus FP; real-Java test: an apostrophe-splicing builder violates
  on or-true, union, function and variable breakouts (each compiles under
  JAXP), the control holds. **No exemplar** (the one property exempted in
  `owasp_test.go`, with the reason in its catalogue `status`): GitHub
  Advisory has no Maven CWE-643 entry and NVD's Java hits are either XXE
  labelled "blind XPath injection" (Apache Ivy CVE-2022-46751, CycloneDX
  CVE-2024-38374) or a whole user-supplied expression evaluated for DoS
  (Apache HertzBeat CVE-2026-24343 / CVE-2026-114442, a resource-exhaustion
  case). **Held-out pilot deferred** for the same reason; revisit when a
  Java CVE with a spliced literal appears.

- **W4-1 — `open-redirect` (CWE-601, O5f).** ✅ Oracle `redirect-target`
  (`internal/experiment/o5.go`, same marker and capture contract as O5a–e;
  the harness's response stub prints the issued redirect as a `Location:`
  line). The ambiguity reason is now per oracle (`structuralOracle.ambiguous`)
  instead of the SQL wording for every O5 member. Catalogue `properties-10`
  property `open-redirect-1` (A01; effects on Servlet `sendRedirect`
  (javax/jakarta), Spring Security `RedirectStrategy`, Spring `RedirectView`,
  `HttpHeaders.setLocation`, `ResponseEntity.location`, JAX-RS
  `Response.seeOther/temporaryRedirect/location`; sanitizers Spring Security
  `UrlUtils.isValidRedirectUrl`, ESAPI redirect-location validators;
  exemplars Tomcat CVE-2023-41080 (FORM auth `//` saved request) and Liferay
  CVE-2024-25609 (`HtmlUtil.escapeRedirect` `//` bypass)); negative control
  `testdata/controls/open-redirect/SafeRedirect.java` + corpus FP; real-Java
  test: a prefix-checking redirect (`startsWith("/")` or the own origin as a
  string) violates on scheme-relative, backslash, tab-split, userinfo and
  suffix-host targets, the control holds. **Held-out pilot ✅ confirmed
  (2026-12-13):** Apache Shiro `shiro-web` 1.12.0, CVE-2023-46750 (not an
  exemplar, though the Tomcat exemplar has the same FORM-auth saved-request
  shape). Spec `testdata/pilot/shiro-web-1.12.0.json` (module-only source
  build, neutral threat model). Offline recon (16 planned units) → Hunt
  (`anthropic/claude-sonnet-5.5`, $0.80, 8 units) → 4 root candidates, one
  anchored on `WebUtils#redirectToSavedRequest` (`savedRequest.getRequestUrl()`
  with `contextRelative = false`, sent unchanged by `RedirectView`); the
  context held that call site but not the `SavedRequest` body, so the model
  inferred the request-controlled URI across the class hop → experiment
  (harness replays `WebUtils.saveRequest` + `redirectToSavedRequest` with
  proxy request/response stubs; correction = 1.13.0 fix `d62387dc`, leading
  `//` collapsed in `SavedRequest.getRequestUrl`): `//{{marker}}.example/…`
  violated, benign held, both corrected cases held → validate
  (`google/gemini-3.8-flash`, $0.03) confirmed, every claim supported, fresh
  replay reproduced; export verified. The other three candidates
  (`issueRedirect` overloads, `PortFilter` host from `getServerName`) have no
  lower-trust caller in context and were not experimented. Corpus: one TP and
  the corrected FP. Jenkins CVE-2026-53437 (tab/newline in the redirect URL)
  stays a possible second pilot.
- **W4-2 — `crypto-misuse` (CWE-327/328/330/338, O8).** ✅ Changed from the
  static-only plan: the observable faces of crypto misuse get a mechanical
  oracle, `crypto-output` (`internal/experiment/o8.go`). Prepare plants
  `/o8crypto/repeat.txt` (one random 16-character block four times, so two
  aligned equal blocks survive any target prefix for 8- and 16-byte block
  ciphers), `distinct.txt` (for normal cases) and a random `secret`; the
  harness prints the target's outputs as `tekmerion-o8-ciphertext`,
  `-digest`, `-token <stream>` and `-roundtrip` (wiring only) lines.
  Violated: a ciphertext with two equal adjacent 16-byte windows (ECB) or
  the plaintext verbatim, two identical ciphertexts of the same plaintext
  (fixed IV/nonce), a digest containing the unsalted MD5/SHA-1 of the secret
  (hex either case, Base64 std/URL, padded or not; textual wrappers
  tolerated), two generator streams with the same ≥2 draws (constant or
  clock seed), or one stream that is `java.util.Random` output — the 48-bit
  LCG state is brute-forced from one observed output (decimal/hex
  `nextInt`/`nextLong`, hex/Base64 `nextBytes`, decimal
  `nextDouble`/`Math.random`) and must predict ≥64 further observed bits
  exactly (false match < 2^-48). Not asserted (static companions, recorded
  in the oracle comment): salted/iterated weak hashes, weak but randomized
  ciphers, short keys, `nextInt(bound)` with a non-power-of-two bound
  (e.g. `RandomStringUtils` character selection), `ThreadLocalRandom`, and
  draws interleaved with unobserved uses. Catalogue `properties-11` property
  `crypto-misuse-1` (A04; effects on JCA `Cipher`/`IvParameterSpec`/
  `GCMParameterSpec`/`MessageDigest`/`SecureRandom`, `java.util.Random`,
  `Math.random`, Commons Codec `DigestUtils`, Commons Lang
  `RandomStringUtils`, Guava `Hashing`; exemplars Spring Security
  CVE-2019-3795 (fixed-seed `SecureRandomFactoryBean`) and JHipster
  CVE-2019-16303 (`RandomStringUtils` reset keys; its `nextInt(bound)`
  encoding is a static companion)); negative control
  `testdata/controls/crypto-misuse/SafeCrypto.java` (AES-GCM with a fresh
  nonce, salted PBKDF2, self-seeded `SecureRandom`) + corpus FP; real-Java
  test: ECB, zero-IV CBC, MD5 hex, SHA-1 `{SHA}` Base64, `Random.nextLong`
  hex, `Random.nextBytes` Base64url, `Math.random` and two `SHA1PRNG`
  seeded with 42 all violate; every control mode holds. **Pilot ✅ confirmed
  (2026-12-13):** Spring Security `spring-security-core` 5.1.4,
  CVE-2019-3795 (`SecureRandomFactoryBean#getObject` seeds SHA1PRNG with a
  configured seed before any draw, so generators built from the same seed
  repeat each other). Spec `testdata/pilot/spring-security-core-5.1.4.json`
  (core + crypto source roots into one jar, neutral threat model). The CVE
  is a catalogue exemplar, so the result is counted only from a run with
  that exemplar **ablated** from the catalogue (recon and Hunt re-run; no
  artifact mentions it): Hunt (`anthropic/claude-sonnet-5.5`, $0.60, 8 of
  14 planned units) → one root on `getObject` → experiment (harness: two
  `getObject()` generators, three 16-byte draws each; correction = 5.1.5
  fix `3ddcbde466`, a draw before `setSeed`): seeded violated (identical
  streams), unseeded held, both corrected cases held → validate
  (`google/gemini-3.8-flash`, $0.02) confirmed, fresh replay reproduced;
  export verified. The non-ablated run ($0.62 + $0.03) reached the same
  root and label. Caveat: the property's negative space asks about a
  SecureRandom given a fixed seed before its first use. The pilot exposed
  a prepare bug: several source roots sharing one artifact indexed every
  class once per root (a `declared` twin), leaving half the methods
  unmapped and every unit blocked; `sourceindex.Build` now reads each
  artifact once and binds a class to the first root holding its file.
  Corpus: one TP and the corrected FP. The ablation was manual (a
  separate binary built from an edited `catalogue.json`); it is now a
  supported, recorded option: `tekmerion recon -hold-out-exemplar
  CVE-2019-3795` (repeatable) drops that exemplar of the selected property
  from every Hunt prompt of the derived runs, rejects an id that is not an
  exemplar of the property, records the ids in the Recon and Hunt run
  manifests (`held_out_exemplars`; never in a model context, where the id
  would name the answer) and surfaces them in the Recon/Hunt reports and
  the export (`held_out_exemplars` + a gap). Exemplars never enter
  `canonicalUnit`, so unit identities equal a normal run's.
