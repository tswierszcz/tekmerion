# Benchmark plan — Tekmerion vs Mythos findings on 20 Java libraries

Status: **draft, 2026-12-13**. Decided: Mythos is an external tool run by the
user, who supplies only its findings; the 20 libraries come from the user's
list; no hard budget cap (spend reported per batch).

## 1. Question

On the same 20 Java libraries, how do Tekmerion's results (recon → Hunt →
experiment → validate) compare with the findings of Mythos, an external
analysis tool run independently by the user? Mythos runs outside Tekmerion;
only its findings enter this benchmark.

## 2. Arms

| Arm | What runs | Output |
|---|---|---|
| **T** | Tekmerion as in the pilots: offline recon, Hunt `anthropic/claude-sonnet-5.5` (GLM fallback), experiment, validate Gemini 3.8 Flash | candidates with labels (`confirmed` / `needs_validation` / `rejected`) |
| **M** | Mythos, run by the user on the same library versions | findings file per library (§7) |

M findings are then **adjudicated on equal footing** through Tekmerion's
own back end: each finding becomes a SARIF result → `hunt -sast` plans the unit
it falls in → experiment + validate as for any candidate (the SAST shape A path
already implemented, OW-2). A finding that cannot be mapped to a unit or an
oracle is triaged by hand and reported separately, not dropped.

## 3. Targets (20)

**The user supplies the list.** For each library: coordinates and version
(or commit). Where a known CVE exists for that version, it is the recall
ground truth (fix commit = corrected control); a library without a known
CVE still counts for precision and novel findings. The sets below are the
fallback proposal only.

Ground truth needs a known CVE with a fix commit (pre-fix revision + fix as
the corrected control), across the catalogue properties.

- **Set D (development, 10):** pilots Tekmerion was tuned on — logback
  CVE-2017-5929, dom4j CVE-2020-10683, commons-text CVE-2022-42889,
  snakeyaml CVE-2022-25857, spring-cloud-function CVE-2022-22963,
  plexus-utils CVE-2017-1000487, Kerby CVE-2023-25613, Shiro CVE-2023-46750,
  Spring Security CVE-2019-3795, Kafka CVE-2026-33557. Specs exist; cost is
  mostly model spend.
- **Set H (held-out, 10):** new targets, never run through Tekmerion, chosen
  before any run and frozen in this document: at least one per property not
  covered by set D (open-redirect #2 e.g. Jenkins CVE-2026-53437,
  file-confinement, markup-injection, query-injection, outbound-request,
  trust-verification, xml-external-entity, …), preferably CVEs published
  **after Mythos's training cutoff** so memorisation does not favour M.

Report D and H separately: D overstates Tekmerion (tuned on it), pre-cutoff
CVEs overstate M (memorised).

## 4. Blinding and fairness

- No arm is told the CVE, the vulnerable method or the fix.
- Catalogue exemplars that are a target's own CVE are held out for that
  target (`recon -hold-out-exemplar`, merged in #109).
- Same library version (same commit) for both arms; Mythos's own inputs are
  the user's choice and are recorded as given.
- Equal spend cap per target per arm (proposal: $3 Hunt/analysis + $1
  validate), recorded; a run that hits the cap is reported as such.
- Every arm runs once per target with a fixed seed/temperature where the
  provider allows; a second run on a 5-target subset estimates variance.

## 5. Metrics

Per arm, on D and H separately:

- **Recall of the known CVE**: a finding/candidate whose root cause lies in
  the fix diff (file + method touched by the fix) — `found`; additionally
  `confirmed` when the experiment reproduces and validate labels it.
- **Confirmed findings** total, and **precision** = confirmed /
  adjudicated findings (unadjudicable findings listed apart).
- **Novel findings**: confirmed findings outside the known CVE (manual
  review before any disclosure; none is published from this benchmark).
- **Cost** (USD, tokens) and **wall time** per target.
- **Coverage honesty**: units deferred/blocked (Tekmerion) vs files the
  model reports it read (M).

## 6. Execution

1. Freeze set H in §3 (specs `testdata/pilot/*.json`, offline prepare and
   reproduction harness per target, as in the pilots) — free.
2. Offline recon + offline Hunt for all 20 — free; check every target's
   known unit is planned (a miss is a recon recall result, recorded).
3. T paid runs (≈ $1–1.5 per target from the pilots → ≈ $25).
4. M findings (supplied by the user) → SARIF conversion → adjudication
   through experiment/validate.
5. Report `docs/pilots/benchmark-20-metrics.md`: tables per arm and set,
   cost, failure analysis; corpus entries for every adjudicated finding.

## 7. Mythos findings format

Mythos exports SARIF 2.1.0. Its rule ids are its own, so they map to
catalogue properties by **CWE** (rule tags, rule relationships, result
`taxa` or a `cwe` property); a result with no CWE and an unknown rule id is
listed as unmapped and triaged by hand. Per library:

1. `tekmerion sast-map -sarif mythos.sarif` — properties hit, unmapped rules,
   skipped (unusable) results; free, offline.
2. One `tekmerion hunt -recon … -sast mythos.sarif` per property listed — the
   selected units are hunted; sinks outside every planned unit are recorded
   as unreached (dormant), skipped results in the provenance.
3. Candidates → experiment → validate as in arm T.

Paths: Mythos's artifact uris may be absolute (`file:///…`) or relative; the
selector matches them as path suffixes of the prepared source tree, so no
rewrite is needed as long as the repository layout below the root is kept.

Tekmerion-side tooling: CWE mapping + lenient ingest + `sast-map` (this
change), the exemplar hold-out flag (`recon -hold-out-exemplar`, #109), and
a reproduction harness per target with a known CVE.

## 8. Open questions

1. The list of 20 libraries (coordinates + versions, known CVEs if any).
2. A sample Mythos SARIF file, to check its CWE tagging and uris against §7.
3. Time frame: one batch, or spread over sessions.
