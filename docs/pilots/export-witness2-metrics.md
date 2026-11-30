# TM6 metrics — plexus-archiver 3.5, confirmed zip slip (witness-context re-run)

Export: `export-witness2/` (provenance real, `export -verify` passed 2026-11-30).
Chain: Recon (offline, source+effect filter, witness paths) → targeted Hunt on the two `AbstractUnArchiver.extract()` units (Claude Sonnet 5.5 @ Anthropic, effort high, prompt **hunt-6**, `-unit` ×2) → experiment (sandbox, spec `experiment-cve-ext`) → Validate (GLM 5.3 @ Z.AI, reasoning cap 16k, prompt **validate-4**, rules **tekmerion-decision-rules-2**).

This is the re-run after the three fixes merged this session (PRs #26/#27/#28); it supersedes the wave-1 `needs_validation` for the CVE candidate. The full-surface unguided picture stays in `export-wave1-metrics.md`.

**Held-out status.** The harness was tuned on zt-zip 1.12. plexus-archiver 3.5 (CVE-2018-1002200, fixed in 3.6.0) was prepared and run without changing any prompt, model or threshold for this library. Caveat: the Recon source+effect selection (PR #25) was designed while looking at both libraries' known answers, so Recon selection is not held out; Hunt and Validate behaviour is.

## Coverage and selection

| | Count |
|---|---|
| API coverage units | 864 |
| Planned by Recon (source + filesystem-effect filter) | 45 |
| → Hunted this targeted run (`-unit` ×2, the two `extract()` entries) | 2 |
| → deferred this wave (not selected) | 43 |
| Candidate occurrences / distinct candidates | 2 / 1 |
| Blocked by the selection filter | 148 |
| Deferred (selection filter + this wave) | 714 |

## Finding

| Candidate | Unit | Experiment | Validation | Decision |
|---|---|---|---|---|
| `f151107b` | `AbstractUnArchiver#extractFile` (the CVE-2018-1002200 site), reached from both `extract()` entries | reproduced (traversal, absolute, symlink) | all 18 claims supported; refuted 0 | **confirmed** |

Summary labels: confirmed **1**, needs_validation **0**, rejected **0**.
Declared premises named in the decision: `o1.principal`, `o2.principal`, `o2.resource` (supported via `["declaration"]`; the label is bounded by the user's threat model).

## Cost and latency

| Stage | Model | Requests | Settled USD | Latency | Schema rejections |
|---|---|---|---|---|---|
| Hunt (2 units) | Sonnet 5.5 | 2 | 0.2648 | 50.0 s, 62.9 s | 0 (both first-try) |
| Experiment | — (local sandbox) | 0 | 0 | — | — |
| Validate | GLM 5.3 | 1 | 0.0418 | 48.7 s | 0 (first-try) |
| **Export total** | | **3** | **0.3066** | | |

Per-Hunt-unit cost this run: **0.132 USD** (wave-1 unguided was 0.084). The rise is the witness-path context: Hunt now admits the cross-class methods on the Ariadne reachability witness (`AbstractZipUnArchiver.execute`, `extractFileIfIncluded`), so each prompt carries more source. That extra context is what moved the CVE from `needs_validation` to `confirmed`.

Whole plexus confirmation chain this session ≈ 0.70 USD (first Hunt 0.245 + re-Hunt 0.265 + validations incl. two failed ≈ 0.19).

## What each fix contributed (all validated end-to-end here)

- **#26 witness context** — Hunt's context for `extract()` now contains `AbstractZipUnArchiver.execute` and `extractFileIfIncluded`, the subclass chain that was missing; without it the confirm chain broke at the context gap.
- **#27 user_declared rule** — the three threat-model premises were supported via `["declaration"]` instead of being rejected for lacking a citation; they are named as `declared_premises` in the decision.
- **#28 hunt-6 falsifiable conditions** — the former "whether resolveFile normalises … is unknown" condition is now the positive, testable `condition-4` ("resolveFile returns a File outside dir when entryName contains '..' or is absolute"), which the experiment supports; no claim is refuted-by-resolution.
