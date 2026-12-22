# Benchmark plan — Tekmerion vs Mythos on 20 Java libraries

Status: **draft, 2026-12-13**. Decided: Mythos is an external tool run by the
user, who supplies only its output (SARIF 2.1.0); the 20 libraries come from
the user's list; no hard budget cap (spend reported per batch). **Both tools
get the same input**: library, source code, commit, the list of CVEs and each
CVE's advisory text.

## 1. Question

**Both tools search the whole library** (decided 2026-12-14): Mythos scans
everything, so Tekmerion does too; the CVE list is a hint and the known
ground truth, not the scope. Given the same library, code, commit and CVE
list, how do Tekmerion and Mythos compare at (a) locating each listed CVE in
the code, (b) proving it (Tekmerion: reproduced by an oracle and confirmed
by validation), and (c) everything else they find in the library — at what
cost and time? Tekmerion's budget is **$20 per library** for all of it.

## 2. Input package (identical for both tools)

One package per library, frozen before any run:

| Field | Content |
|---|---|
| library | name + Maven coordinates |
| repository | Git URL |
| commit | the scanned revision (40 hex), affected by every listed CVE |
| CVE list | CVE ids **and the advisory text** of each — the same text to both, frozen as a file (`advisories/<CVE>.txt` or `.md`) |

Not given to either tool: the fix commit, the vulnerable file/method, any
reproducer. The organiser keeps the **fix commit per CVE as ground truth**
(scoring only, §5). The advisory text is taken as published (NVD/GHSA
description) with any link to the fix commit or patch removed, so neither
tool can read the fix from it. If the text names the vulnerable class or
method, both tools see it; the report records, per CVE, whether it does
(`advisory_names_sink: yes/no`), since that makes "located" much easier.

Tekmerion reads the advisory through the intake spec: `cve.id` plus
`cve.references[].file` pointing at the frozen text (offline, no fetch);
`fix_commit`, `patch_file` and `reproducer` stay empty.

## 3. Arms

| Arm | What runs | Output |
|---|---|---|
| **T** | Tekmerion per library, within one library budget ($20): `prepare` → one offline `recon -property P` per catalogue property → (1) **guided runs**, per CVE: `intake` (goal `confirm_cve`) → `hunt -intake` (advisory-guided: no patch, units selected by the code the advisory names, advisory shown to Hunt as untrusted context — #111) → `experiment` → `validate`; then (2) the **full scan**: every planned Recon unit of every property not already covered by a guided run, in Hunt waves (`hunt -unit …`), each candidate experimented (default spec without a corrected control) and the reproduced ones validated. Hunt `anthropic/claude-sonnet-5.5` (per-library `hunt_model`, e.g. GLM `z-ai` + `use_json_schema`, where Sonnet refuses), validate `google/gemini-3.8-flash`. | candidates with labels `confirmed` / `needs_validation` / `rejected`, one export per guided run and per wave |
| **M** | Mythos, run by the user on the same package | SARIF 2.1.0 per library |

Tekmerion's intake spec holds one CVE, so a library with *k* listed CVEs is
*k* guided runs sharing one `prepare` and the Recon of their property. The
guided runs come first, so the library budget is spent on the CVE hints
before the rest of the library; the scan then covers what is left in
property order (the CVEs' properties first) until the budget is spent, and
the report says how far it got.

**Fairness rule — catalogue exemplars.** If a listed CVE is an exemplar in
Tekmerion's catalogue, the catalogue would tell Tekmerion its sink and
mechanism, which Mythos does not get. Such runs use `recon
-hold-out-exemplar CVE-…` (#109), so T knows only what the package says.

## 4. Mythos output intake

Mythos's SARIF is read with Tekmerion's lenient SARIF ingest (#110): rule
ids map to catalogue properties by CWE; unusable results are listed, not
dropped.

1. **Matching to the CVE list** (main metric, §5): each Mythos result is
   matched against the fix-commit ground truth (file + method/line range
   touched by the fix). Matching is done by the organiser's scorer
   (`tekmerion bench-score`), not by
   either tool. If Mythos tags a result with a CVE id, that tag is recorded
   but not required.
2. **Adjudication on equal footing** (optional, for precision): `tekmerion
   sast-map -sarif mythos.sarif`, then one `hunt -sast` per property listed,
   then experiment + validate. This tells whether a Mythos result is
   reproducible by the same oracles that confirm T's candidates. Results
   with no oracle (unmapped CWE, no location) are triaged by hand and
   reported apart.

Paths: absolute `file:///…` or relative uris both work (suffix match on the
prepared source tree).

## 5. Metrics

Per tool, per CVE (then aggregated per library and overall):

- **located**: a result whose location lies in the fix diff (same file, a
  method or line range the fix touches).
- **located ±1** (reported beside located, never replacing it): located, or
  inside a direct caller of a fix method — one hop up the prepared Ariadne
  call graph (static initializers not expanded). It credits the call site
  whose argument reaches a fixed callee (fix in `getOrderClause`, candidate
  in `createCountQuery`). A result counted here is not an extra.
- **proven**: T — the located candidate is `confirmed` (experiment
  reproduced, independent validation, fresh replay). M — the located result
  is reproduced through adjudication (§4.2), when run; otherwise "located
  only".
- **missed**: neither located nor proven; for T recorded with the stage it
  stopped at (recon did not plan the unit / Hunt did not cite it /
  experiment held / validation rejected / budget).
- **extra results**: results outside every listed CVE's fix diff, counted
  per library — the rest of the whole-library search, a first-class result
  for both tools. Adjudicated where possible (§4.2 for M; for T its own
  oracle and validation labels: reproduced / confirmed). Every confirmed one
  is a possible new vulnerability: checked by hand for novelty (Tekmerion
  leaves Novelty `undetermined`) and reviewed before any disclosure; none is
  published from this benchmark.
- **scan coverage** (T): per library and property, Recon units planned,
  covered by guided runs, hunted by the scan, and whether the budget stopped
  it.
- **cost** (USD, tokens) and **wall time** per CVE and per library, for T;
  for M as the user reports it.

Report also: how many listed CVEs have an oracle in Tekmerion's catalogue at
all (a CVE in a class with no oracle can be located but not proven by T —
reported as a coverage limit, not a miss).

## 6. Execution

1. User supplies the 20 packages (§2) and keeps the fix commits.
2. Tekmerion side, free: per library `prepare` + offline `recon`; per CVE an
   intake spec (`testdata/benchmark/<lib>/<cve>.json`) and an offline Hunt
   dry run — checks every package builds and the CVE's class has a property.
   Exemplar hold-out set where §3 requires it.
3. Per CVE, a reproduction harness for the experiment (generated from the
   oracle template where possible, written by hand otherwise, as in the
   pilots) — needed for "proven".
4. T paid runs (≈ $1–1.5 per CVE from the pilots).
5. M: user runs Mythos on the same packages, returns SARIF.
6. Scoring (§5) against the fix commits; optional M adjudication (§4.2):
   `tekmerion bench-score -cve ID -patch FIX.patch -work PREPARED
   -export T_EXPORT -sarif MYTHOS.sarif -tool mythos` — a result is
   *located* on a changed line or inside a method that contains one (method
   boundaries from the prepared source index), *proven* when located and
   labelled `confirmed`, else *extra*.
7. Report `docs/pilots/benchmark-20-metrics.md`: per-CVE table (located /
   proven / missed stage / cost) for both tools, extras, failure analysis;
   corpus entries for every adjudicated result.

Variance: a second T run on a 5-CVE subset.

### 6.1 Series runner (`bench-run`, `bench-report`)

Steps 2–6 run from one organiser file, `tekmerion-bench-series-1`
(paths relative to it):

```json
{
  "schema_version": "tekmerion-bench-series-1",
  "ariadne": "/opt/src/ariadne/bin/ariadne",
  "hunt_model": "models/hunt-sonnet.json",
  "validate_model": "models/validate-gemini.json",
  "prices": "pricing.json",
  "validate_budget": "budget-validate.json",
  "external_tool": "mythos",
  "confirmation_budget": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "3.00", "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 20, "max_tokens": 2000000, "wall_time_seconds": 2400},
  "libraries": [{
    "id": "kerby",
    "package": "kerby/package.json",
    "project": "kerby/project.json", "checkout": "/src/directory-kerby",
    "external_sarif": "kerby/mythos.sarif",
    "cves": {"CVE-2023-25613": {"property": "ldap-filter-injection", "fix_patch": "kerby/fix-CVE-2023-25613.patch"}}
  }]
}
```

- `package` is the frozen §2 package (library, coordinates, repository,
  commit, `cves[].advisory`), the file both tools get. Everything
  organiser-only — the property chosen from the advisory, the fix patch, an
  optional hand-written `experiment` spec, `skip` — sits in the series.
- Prepared input: `prepared_work`, or `project` (tekmerion-project-1 build
  recipe) + `checkout` for `prepare`.
- `hunt_model` on a library overrides the series' Hunt model (GLM `z-ai`
  with `use_json_schema` where Sonnet refuses the class).
- Full scan: `library_budget_usd` (default `20.00`; per library
  `budget_usd`) caps every paid step of a library — guided Hunts (their
  intake confirmation budget is capped to what is left), scan waves and
  validations; below $0.25 left a step is not started and the record says
  so. `scan_budget` (default: the confirmation budget) is the template for
  each wave, its limit capped likewise; `scan_wave_units` (default 16)
  units per wave. Per library: `scan_properties` (default every catalogue
  property, the CVEs' first), `scan_experiments` (property → hand spec;
  default `bench-spec` without `-fix`: no corrected control, since no CVE
  fix corrects a scan candidate; properties with no default oracle payload
  get their candidates recorded, not experimented) and `skip_scan`.
- Scan plan (`scan_plan`, default `{"entries":128,"per_sink":2,"exploration":4}`;
  `{"off":true}` restores the Recon-context units): each bench Recon runs
  with `recon -scan-entries/-scan-per-sink/-scan-exploration -scan-plan`,
  so the scan hunts the API entries with a static Ariadne path to the
  property's effect calls, beyond the Recon model context (16 entries),
  at most two per effect sink (the method making the effect call), plus
  four exploration entries per property without such a path. The plan only
  adds Recon units; guided runs select from the same Recon as before. Waves
  hold one level each (a sink's 1st entry, its 2nd, exploration) and run
  in `scan.json` `wave_order`: every property's 1st-per-sink waves first,
  interleaved in proportion to each plan, then 2nd entries, exploration
  last — the budget reaches distinct sinks before variants. Beanutils
  offline (2026-12-14): 1019 entries per property; before, 16 per property
  in identity order (288 units, none with an effect path in 12 properties);
  now 249 units: property-path-reflection 139 routed → 54 sinks → 85 units;
  file-confinement 571 and outbound-request 552 routed entries all reach a
  single commons-logging `LogFactory` sink → 2 units each; 12 properties
  without a path → 4 exploration units each. `bench-report` shows routed
  entries and sinks per property.
- One offline `recon -property P` per property per library (new flag: one
  prepared build serves every property; recorded in the Recon manifest),
  ablating every CVE of the library that is an exemplar of P.
- `tekmerion bench-run -series S -out DIR [-offline] [-workers N] [-only LIB[/CVE]]`:
  per library `prepare` (unless given) and one offline Recon per property —
  the library's CVEs that are catalogue exemplars of it are held out
  (`recon -hold-out-exemplar`, §3); optional `recon_callees` (`off` | `guided` |
  `all`, default `off`, overridable per library) enables `recon -callees`;
  optional `-workers N` (`1..8`) runs independent libraries in parallel and
  `hunt_workers` (`1..8`) forwards `-workers N` to `tekmerion hunt`; optional
  `guided_max_units` (default 8, `1..64`) sets each CVE-guided Hunt wave
  (`hunt -max-units`): the advisory-ranked units it takes; per CVE
  intake (advisory only) → Hunt → experiment every candidate → validate the
  reproduced ones → export; then the full scan in waves (`DIR/<lib>/scan/`,
  record `scan.json`). `-only LIB/CVE` runs that guided run alone, no scan. Each
  step is a child `tekmerion` process with its own log under
  `DIR/<lib>/<cve>/`; `run.json` records finished steps, so a rerun continues
  (an unfinished step is redone from an empty directory, export is redone when
  a validation finished later). A CVE whose Hunt tasks all failed (refusing
  gateway, exhausted guardrail) cancels in-flight workers and stops the series.
  `-offline` (separate `-out`) is the free check of step 2: builds, Recon per
  property, intake, an offline Hunt plan and the scan plan (units per
  property — at roughly $0.14 per unit with Sonnet, the cost estimate).
- Experiment spec: the organiser's, else the property's default
  (`harness_from: candidate`, the fix as correction, one ordinary value and
  one candidate payload, both again against the fix). Defaults exist for O1
  (`file-confinement`, `command-execution`), O2 (`file-read-confinement`,
  `xml-external-entity`), O3 (`outbound-request`, via `{{endpoint}}`), O4
  (`unsafe-deserialization`, via `sentinel-bytes`), O5 (markup, line, query,
  filter, XPath, redirect), O7 (`resource-exhaustion`, requiring `scaled_int`
  or `measure_allocation`), and O9 (`property-path-reflection`). The remaining
  four properties (`expression-injection`, `trust-verification`,
  `credential-check`, `crypto-misuse`) need a hand-written spec, else their
  candidates are not experimented. `tekmerion bench-spec -property P -fix
  PATCH` prints the default to start from.
- `tekmerion bench-report -series S -out DIR [-format markdown|json]`
  (offline, rerunnable when Mythos's SARIF arrives): per CVE the T stage
  (`proven`, or where it was lost: `validate`, `experiment`, `hunt`,
  `selection`) scored over **all** of the library's T results (guided and
  scan), located / proven, guided-run cost, Mythos located; per library both
  tools' results and extras (T: reproduced / confirmed), T cost against the
  budget, the scan's coverage per property, and the list of T extras. Its markdown is the body of
  `docs/pilots/benchmark-20-metrics.md`.

Kerby check (2026-12-14, series `/opt/src/tekmerion-pilot/bench-kerby/series.json`):
`-offline` 17 s, intake selects `doGetIdentity`; paid run with the default
LDAP spec (no hand harness) — 2 candidates, one refused (its proposed
harness sets up the abstract `AbstractIdentityBackend`, not a build-verified
class), one reproduced and `confirmed`; stage `proven`, $1.14, 432 s.

## 7. Dress rehearsal — Kerby CVE-2023-25613 (2026-12-13)

Benchmark format end to end on one known target, Tekmerion arm only.
Package: `org.apache.kerby:ldap-backend` 2.0.2 at `5b4cf45`, CVE id + GHSA
advisory text (names only `LdapIdentityBackend`; CWE-74 in the advisory, so
the property `ldap-filter-injection` was chosen from its wording). No fix
given to Hunt. Files: `/opt/src/tekmerion-pilot/bench-kerby`
(`package.json`, `advisories/`, `run-bench.sh`, `score.txt`).

| Stage | Result |
|---|---|
| intake → advisory-guided selection | 6 of 9 planned units (all of `LdapIdentityBackend`, incl. `doGetIdentity`) |
| Hunt (Sonnet 5.5) | 2 candidates, $0.96, 7 requests |
| experiment (local, every candidate) | both reproduced (O5d filter-structure) |
| validate (Gemini 3.8 Flash) | 1 `confirmed` ($0.04); 1 `needs_validation` — `doStop` entry, disqualified because the Recon graph shows no public path to it ($0.03) |
| export | verified |
| `bench-score` vs fix `a8901ed` | 1 fix method (`doGetIdentity`); results 2, located 2, proven 1, extra 0 |
| total | **$1.03**, 463 s wall |

Lessons for the full run:

- The advisory's CWE (74) is not a catalogue CWE; the property is chosen
  per CVE from the advisory wording and recorded in the package.
- The experiment harness and its corrected control came from the earlier
  pilot; for the benchmark each CVE's harness is prepared in advance and its
  control uses the fix, which Hunt never sees — reported as such.
- Generated harnesses (`harness_from: "candidate"`) replace the hand
  harness when Hunt proposes one: for service sinks (LDAP/JDBC/JNDI) it uses
  the `recorder` token (see OWASP plan, generated harness for service sinks).
  Per CVE the organiser then writes only the experiment cases (normal,
  candidate with `{{marker}}` for O5, corrected controls) and the fix patch;
  a hand harness stays the fallback when no proposal reproduces.
  Kerby check (2026-12-14, `run-gen.sh`, $0.97): 2 of 3 candidates came
  with a harness and both reproduced without the hand harness.
- One `prepare` + `recon` per library, then per CVE: intake → Hunt →
  experiment for every candidate → validate the reproduced ones → export →
  `bench-score`; `run-bench.sh` is the template.

## 8. Open questions

1. The 20 packages (§2): coordinates, repository, commit, CVE ids and the
   advisory text per CVE.
2. A sample Mythos SARIF, to check its CWE tagging, uris and whether it tags
   results with CVE ids.
3. Time frame: one batch, or spread over sessions.
