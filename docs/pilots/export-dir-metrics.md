# TM6 metrics — plexus-archiver 3.5, DirectoryArchiver traversals confirmed

Export: `export-dir/` (provenance real, `export -verify` passed 2026-11-30).
Chain: Recon (offline, source+effect filter, witness paths) → targeted Hunt on three units (Claude Sonnet 5.5 @ Anthropic, effort high, prompt **hunt-6**, `-unit` ×3) → experiments (sandbox, spec `experiment-dir`) → Validate (GLM 5.3 @ Z.AI, reasoning cap 16k, prompt **validate-4**, rules **tekmerion-decision-rules-2**).

This is the re-run of the three wave-1 candidates that were left `needs_validation`, after the witness-context, `user_declared` and falsifiable-condition fixes (#26/#27/#28). The CVE confirmation is recorded separately in `export-witness2/` (a different targeted Hunt run); the three confirmed plexus findings span the two exports.

## Coverage and selection

| | Count |
|---|---|
| API coverage units | 864 |
| Hunted this targeted run (`-unit` ×3) | 3 |
| → candidate | 2 (DirectoryArchiver#execute, #copyFile) |
| → checked, no candidate | 1 (ResourceUtils#copyFile) |
| Blocked by the selection filter | 148 |
| Deferred (selection filter + this wave) | 713 |

## Findings

| Candidate | Unit | Experiment | Validation | Decision |
|---|---|---|---|---|
| `965bf9d3` | `DirectoryArchiver#execute` (DirectoryArchiver.java:86) | reproduced (traversal) | all claims supported, refuted 0 | **confirmed** |
| `348a143d` | `DirectoryArchiver#copyFile` (DirectoryArchiver.java:134) | reproduced (traversal) | all claims supported, refuted 0 | **confirmed** |
| — | `ResourceUtils#copyFile` (ResourceUtils.java:85) | — | — | **no_candidate** |

Summary labels: confirmed **2**, needs_validation **0**, rejected **0**; plus one `no_candidate`.
Declared premise named in each decision: `o1.principal` (supported via `["declaration"]`).

**Why this matters.** `DirectoryArchiver#execute` builds the output path by plain string concatenation of `destDirectory.getCanonicalPath()`, the separator and the entry name, with no containment check, and `copyFile` writes through it. This is a **second file-confinement traversal, on a different write path from the CVE**, and the official 3.6.0 fix (commit 58bc24e4) only added a containment check to `AbstractUnArchiver.extractFile` — it does not cover the `DirectoryArchiver` path. An absolute entry name does not escape here (concatenation keeps it under the destination); only `..` traversal does, which the experiment reproduces.

**ResourceUtils#copyFile** was a wave-1 `needs_validation` candidate (`22e687b8`, a boundary probe where the harness supplied `outFile`). Re-hunted with `hunt-6` and the witness context (which now includes the `TarResource`/`TarFile` methods on its lower-trust path), the model reviewed it and returned **no_candidate** — the matured pipeline dismisses the boundary artifact instead of forcing it.

## Cost and latency (this export ledger)

| Stage | Model | Requests | Settled USD | Notes |
|---|---|---|---|---|
| Hunt (3 units) | Sonnet 5.5 | 3 | 0.321 | all `hunt-6`, first-try; 25–52 s each |
| Experiments | — (local sandbox) | 0 | 0 | two reproduced |
| Validate (2 candidates) | GLM 5.3 | 4 | 0.085 | each candidate: 1 interrupted attempt then 1 completed |
| **Export total** | | **7** | **0.407** | |

Operational note: a first attempt at this trio stranded ~0.33 USD — a 1 USD budget could not reserve the ~0.73 USD per-request credit for the third unit's retry, and the aborted run never finalized (unusable for experiments). Re-run with a 3 USD cap (actual Hunt spend 0.32); lesson: size `limit_usd` above (units × worst-case attempts × per-request reservation).

## plexus-archiver confirmed findings (all three)

| Finding | Export | Note |
|---|---|---|
| `AbstractUnArchiver#extractFile` (CVE-2018-1002200 zip slip) | `export-witness2/` | fixed in 3.6.0 |
| `DirectoryArchiver#execute` | `export-dir/` | second traversal, not covered by the 3.6.0 fix |
| `DirectoryArchiver#copyFile` | `export-dir/` | same defect path, deeper frame |
