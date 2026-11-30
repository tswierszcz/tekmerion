# TM6 metrics — plexus-archiver 3.5, held-out unguided run (wave 1)

Export: `export-wave1/` (provenance real, `export -verify` passed 2026-11-29).
Chain: Recon (offline, source+effect filter) → Hunt wave 1 (Claude Sonnet 5.5 @ Anthropic, effort high, prompt hunt-5, no `-unit`) → experiments (sandbox) → Validate (GLM 5.3 @ Z.AI, reasoning cap 16k, prompt validate-3).

**Held-out status.** The harness was tuned on zt-zip 1.12. plexus-archiver 3.5 (CVE-2018-1002200, fixed in 3.6.0) was prepared and run without changing any prompt, model or threshold. Caveat: the Recon source+effect selection (PR #25) was designed while looking at both libraries' known answers, so this run is held-out for Hunt/Validate behaviour but not for Recon selection.

## Coverage and selection

| | Count |
|---|---|
| API coverage units | 864 |
| Planned by Recon (source + filesystem-effect filter) | 45 |
| → checked (source review, no candidate) | 33 |
| → candidate | 5 occurrences → 4 distinct candidates |
| → deferred by Hunt (caller/subclass source outside context) | 7 |
| Deferred by the selection filter (no source+effect path) | 678 |
| Blocked by the selection filter | 148 |

## Findings

| Candidate | Unit | Experiment | Validation | Decision |
|---|---|---|---|---|
| `f151107b` | `AbstractUnArchiver#extractFile` (the CVE-2018-1002200 site) | reproduced | wave 1: mechanism/effect supported, trust premises + subclass `execute()` unresolved | **needs_validation** → **confirmed** (re-run, see Update) |
| `965bf9d3` | `DirectoryArchiver#execute` | reproduced | mechanism/effect supported, lower-trust control of entry name unresolved | **needs_validation** |
| `348a143d` | `DirectoryArchiver#copyFile` | not run (same defect path as `965bf9d3`) | not run | **needs_validation** |
| `22e687b8` | `ResourceUtils#copyFile` | reproduced (boundary probe; harness supplies `outFile`) | failed: both GLM attempts cited lines outside the supplied excerpts | **needs_validation** |

Summary labels (wave 1): confirmed **0**, needs_validation **4**, rejected **0**. After the re-run below: the CVE candidate `f151107b` is **confirmed**; the other three remain `needs_validation`.

**Key result.** Unguided Hunt found the real CVE zip slip in `extractFile` and the experiment reproduced it end-to-end through the public `ZipUnArchiver#extract()` API. The verifier marked the mechanism, effect, resource and controlled-input claims **supported**, but returned `needs_validation`: the `user_declared` trust premises and the concrete subclass `execute()` that passes the archive entry name to `extractFile` are outside the bounded Hunt/verifier context (the known superclass/cross-class context gap), so the full chain is not confirmable from source. `DirectoryArchiver#execute` is a **second traversal not covered by the 3.6.0 fix** (the copy-to-directory path), reproduced and with the same unresolved trust premise.

## Update (2026-11-30): CVE candidate confirmed

The `f151107b` zip slip was moved from `needs_validation` to **confirmed** in a targeted re-run, recorded in `export-witness2/` (`export -verify` passed) and `export-witness2-metrics.md`. The wave-1 export and the numbers in this file are unchanged — they remain the dated snapshot of the original unguided run. Three fixes, each merged and validated end-to-end, closed the gaps this file listed as open:

- **#26 witness-path context** closed the binding context gap (open item 1): Hunt's context for the `extract()` units now contains the subclass chain `AbstractZipUnArchiver.execute` → `extractFileIfIncluded`, drawn from the Ariadne reachability witness Recon already computed.
- **#27 `user_declared` rule** (open item 2): threat-model premises are supported via evidence `["declaration"]` when nothing contradicts them, and are named as `declared_premises` in the decision, so the label stays bounded by the declared model.
- **#28 `hunt-6` falsifiable conditions**: the former "whether `resolveFile` normalises … is unknown" condition became a positive, testable claim the experiment supports, so it is no longer refuted-by-resolution.

Re-run chain: targeted Hunt on the two `extract()` units (prompt `hunt-6`) → experiment (spec `experiment-cve-ext`, adds absolute-path and symlink cases, all reproduced) → Validate (`validate-4`, rules `tekmerion-decision-rules-2`): all 18 claims supported, 0 refuted. Re-run LLM spend ≈ 0.31 USD (2 Hunt + 1 Validate).

## Cost and time

| Stage | Calls | Settled USD | Outstanding USD | Notes |
|---|---|---|---|---|
| Hunt | 51 (45 units, 6 retries) | 3.781 | 0.728 | all finish `stop`, 13–65 s each, 1.41M tokens; one call interrupted after 1.8 s (outstanding) |
| Experiments | 0 model calls | 0 | 0 | sandbox only |
| Validate | 5 (2 candidates) | 0.104 | 0 | 140–2882 reasoning tokens with the 16k cap |
| **Total** | **54** (export ledger) | **3.852** | **0.728** | ≤ 4.580 USD |

Derived: **0.084 USD per Hunt candidate occurrence** (3.78/45 units ≈ 0.084 USD/unit, same as zt-zip wave 14's 0.074). Hunt wall time ≈ 1177 s. Validation ≈ 0.035 USD per candidate assessed.

## Schema rejections (retries)

- Hunt: 5 of 51 calls rejected on `role-specific structured output validation failed` (citation outside excerpts), 1 gateway error; all recovered within the 3-attempt budget. ~12 % rejection rate, lower than zt-zip wave 14's 30 %.
- Validate: 3 of 5 calls rejected on citation-outside-excerpts; the `ResourceUtils` candidate exhausted both attempts and produced no decision (export records it as needs_validation, validation not run).

## Open items

1. ~~**Context gap is now the binding limit.**~~ **Resolved (PR #26).** The CVE defect lives in the shared helper `extractFile`; Hunt found it from the sibling `extract()` unit but could not confirm the chain without the subclass `execute()`. Hunt now admits the methods on Recon's Ariadne reachability witness paths, so `execute()` and `extractFileIfIncluded` are in context. Downward flow from the `extract()` entry is covered; an upward caller from a deep-helper entry is still not (a separate, larger step).
2. ~~`user_declared` conditions → `unresolved` → `needs_validation` …~~ **Resolved (PR #27).** A `user_declared` claim may be supported via evidence `["declaration"]` when nothing supplied contradicts it; such claims are listed as `declared_premises` in the decision. A related hazard surfaced and was fixed separately: a `model_inferred` condition phrased as an uncertainty ("whether X is unknown") is refuted once an experiment resolves it, mislabelling a reproduced defect as rejected — `hunt-6` (PR #28) now requires conditions to be falsifiable claims about the code, with uncertainties in `counterarguments`.
3. Validate citation-outside-excerpts rejections (same class as Hunt's).
4. `DirectoryArchiver#copyFile` (`348a143d`) duplicates the `execute` defect path and had no experiment of its own.
