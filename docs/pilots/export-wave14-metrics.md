# TM6 metrics — zt-zip 1.12, official unguided run (wave 14)

Export: `export-wave14/` (provenance real, `export -verify` passed 2026-11-29).
Chain: Recon-v2 (offline) → Hunt wave 14 (Claude Sonnet 5.5 @ Anthropic, effort high, prompt hunt-5, no `-unit`) → experiments (sandbox) → Validate (GLM 5.3 @ Z.AI, reasoning cap 16k, prompt validate-3).

## Discovery

| Metric | Value |
|---|---|
| Recon units | 320 (15 planned, 285 deferred "entry context limit", 20 blocked) |
| Hunt units examined | 15 of 320 (4.7 %) |
| Hunt outcomes | 11 checked, 2 candidate, 1 deferred (replaceEntries: body not in context), 1 blocked (FileExistsException(Exception): 3× citation outside saved excerpts) |
| Candidates | 2, both citation-valid |
| Confirmed | 2 (unpack → `ZipUtil$Unpacker.process`, unwrap → `ZipUtil$Unwraper.process`) |
| Rejected / needs validation | 0 / 0 |
| Known zip-slip paths in planned units found | 2 of 2 |

## Model calls

| Metric | Hunt | Validate |
|---|---|---|
| Calls | 20 | 2 |
| Cost | 1.1110 USD | 0.0474 USD |
| Cost per examined unit | 0.074 USD | — |
| Cost per confirmed finding (whole chain) | 0.579 USD | |
| Schema rejections | 6 / 20 (30 %), all "citation outside saved excerpts" | 0 / 2 |
| Units needing a retry | 3 / 15 (20 %); 12 accepted on 1st attempt | 0 |
| finish_reason | 20× stop (no length runaway) | 2× stop |
| Tokens in / out | 293.8k / 52.3k | ~16k / 6.2k |
| Model seconds | 381 s total, median 14.6 s per call | 27 s, 29 s |

Total LLM spend for the exported chain: **1.158 USD**, nothing outstanding.

## Time (machine time from saved state)

| Step | Wall time |
|---|---|
| Hunt wave (15 units, sequential) | 394 s |
| Experiment unpack | 42 s → reproduced |
| Experiment unwrap, run 1 | inconclusive (exact predicted `top/../../` case hit the sandbox's read-only `/`) |
| Experiment unwrap, run b | 51 s → reproduced (one-level `top/../escaped.txt`) |
| Validate unpack / unwrap | 34 s / 36 s → confirmed |

Time to reproduction from Hunt start (clock, incl. writing specs): unpack ≈ 10 min, unwrap ≈ 12 min. Time to both confirmed ≈ 17.5 min.

## Caveats for the report

- Coverage: only 15 of 320 units were examined; 285 deferred by the entry-context limit, including most `ZipUtil.unpack(File, File, …)` entry points. Recon planning picked several low-value units (toString, clone, constructors).
- Contamination: CVE-2018-1002201 is public; both models may have seen it in training. A held-out library is needed to measure discovery.
- Harness tuned on this target (prompts hunt-2…hunt-5, context ordering, nested classes) before this run.
- Unwrap: the verifier marked the effect claim (two-level prediction) supported on the one-level reproduction; it noted the substitution. The candidate's `o1.resource` text is a declaration, not a resource.
- Candidate identity depends on the model's anchor wording: the wave-14 unpack candidate (`b978…`) is the same defect as the wave-8 one (`f1b8…`) but has a different ID.
- Hunt run status is `failed` only because of the one blocked unit (PR #23 behaviour); the report says "Completion: incomplete".
