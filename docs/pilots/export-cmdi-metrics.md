# TM6 metrics — plexus-utils 3.0.15, command injection confirmed (2nd property)

Export: `export-cmdi/` (provenance real, `export -verify` passed 2026-11-30).
Chain: Recon (offline, property **command-execution**, effect-only to Runtime/ProcessBuilder) → targeted Hunt on `Commandline.execute` (Claude Sonnet 5.5 @ Anthropic, prompt hunt-6) → experiment (sandbox, spec `experiment-cmdi`) → Validate (GLM 5.3 @ Z.AI, prompt validate-4, rules tekmerion-decision-rules-2).

This is the **first confirmed finding on a second vulnerability type**, produced by the property-parameterized harness (PRs #31–#33) with no pipeline changes. The first property was file-confinement (zip slip in plexus-archiver / zt-zip).

**Target.** plexus-utils 3.0.15, CVE-2017-1000487 (OS command injection in `org.codehaus.plexus.util.cli`, CVSS 9.8), fixed in 3.0.16 — held-out pre-fix, the same build ecosystem as the plexus-archiver pilot.

## Coverage and selection

| | Count |
|---|---|
| API coverage units | 1062 |
| Planned by Recon (effect path to Runtime/ProcessBuilder, max-entries 24) | 22 |
| Hunted this targeted run (`-unit` ×1) | 1 (`Commandline.execute`) |
| → candidate | 1 |
| Blocked by the selection filter | 86 |
| Deferred | 975 |

## Finding

| Candidate | Unit | Mechanism | Experiment | Validation | Decision |
|---|---|---|---|---|---|
| `d532eb13` | `Commandline#execute` (Commandline.java:634, `exec( getShellCommandline(), environment )`) | `unsanitized-argument` | reproduced | all claims supported, refuted 0 | **confirmed** |

Summary labels: confirmed **1**, needs_validation **0**, rejected **0**.
Declared premises named in the decision: `o1.principal`, `o1.controlled_input` (supported via `["declaration"]`).

**Mechanism (CVE-2017-1000487).** `Commandline.execute()` passes the array from `getShellCommandline()` straight to `Runtime.exec`. On the Bourne shell, `StringUtils.quoteAndEscape` returns an argument **verbatim** when it already starts and ends with the shell quote character (`'`), so a crafted argument splices live shell syntax into the `/bin/sh -c` string. The 3.0.16 fix switches to unconditional single-quote quoting (`quoteOneItem`), closing the bypass.

**Experiment** (`experiment-cmdi`, harness `CmdInjectHarness`): the candidate argument `''; echo pwned > /tmp/…; echo ''` wrote a file outside the confinement directory on 3.0.15; a plain argument and an argument with spaces/metacharacters wrote nothing; the two corrected (3.0.16) controls held. The confinement observer is the **same filesystem observer** used for file-confinement — command injection reused it unchanged (an injected command that writes outside the jail is the observed effect).

## Cost and latency (this export ledger)

| Stage | Model | Requests | Settled USD | Notes |
|---|---|---|---|---|
| Hunt (1 unit) | Sonnet 5.5 | 1 | 0.094 | hunt-6, first-try |
| Experiment | — (local sandbox) | 0 | 0 | reproduced |
| Validate | GLM 5.3 | 1 | 0.026 | first-try, confirmed |
| **Export total** | | **2** | **0.120** | |

## What a second vulnerability type cost

The parameterization (PRs #31–#33) was the one-time investment. Adding command injection on top of it required only data + a small harness, no prompt/context/decision-rule debugging:

- target choice + project manifest (`testdata/pilot/plexus-utils-3.0.15.json`, property `command-execution`);
- one `tekmerion prepare` run (bundle, 1276/1276 methods);
- a ~50-line experiment harness (`CmdInjectHarness.java`) + the 3.0.16 fix as the correction patch (`fix-commandline.patch`), smoke-validated directly before any paid call;
- **~0.12 USD** of paid Hunt + Validate.

Two operational notes for the next type: run Recon with a modest `-max-entries` (a large offline Baseline Output is embedded in each Hunt context and otherwise starves the method excerpts), and give each Hunt/experiment/validate run a fresh `-state` directory.
