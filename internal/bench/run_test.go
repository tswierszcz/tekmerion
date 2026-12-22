package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tswierszcz/tekmerion/internal/experiment"
	"github.com/tswierszcz/tekmerion/internal/harness"
	"github.com/tswierszcz/tekmerion/internal/sourceindex"
)

// fakeExec stands in for the tekmerion binary: it creates each state
// directory and answers `report` with canned JSON. Guided Hunts (-intake)
// propose candA and candB; each full-scan wave proposes one new candidate
// in another file (an extra).
type fakeExec struct {
	mu    sync.Mutex
	t     *testing.T
	calls []string
	// huntFails makes every Hunt task fail (a refusing gateway).
	huntFails bool
	// huntFailsLog optionally triggers a refusing gateway for matching log paths.
	huntFailsLog func(log string) bool
	// onRun optionally hooks Run before modifying fakeExec state (without holding mu).
	onRun func(ctx context.Context, log string, args []string) error
	// refuse lists candidate ids whose experiment is refused.
	refuse map[string]bool
	// validateFails makes validation fail until cleared.
	validateFails bool
	// reports maps a state dir to its `report -format json` output.
	reports map[string]string
	// rootCause maps a candidate id to its export root cause.
	rootCause map[string]string
	labels    map[string]string
	huntCands map[string][]string
	waves     int
	units     int
	args      map[string][]string // last args per command
}

func flagVal(args []string, name string) string {
	for i := range args {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (f *fakeExec) Run(ctx context.Context, log string, args ...string) error {
	if f.onRun != nil {
		if err := f.onRun(ctx, log, args); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args[0])
	f.args[args[0]] = append([]string(nil), args...)
	_ = os.WriteFile(log, []byte(strings.Join(args, " ")+"\n"), 0o644)
	switch args[0] {
	case "recon", "hunt", "experiment", "validate":
		dir := flagVal(args, "-state")
		if args[0] == "experiment" && f.refuse[flagVal(args, "-candidate")] {
			_ = os.WriteFile(log, []byte("tekmerion: harness_from candidate: no occurrence of the Hunt candidate proposed a harness\n"), 0o644)
			return errors.New("exit status 1")
		}
		if args[0] == "validate" && f.validateFails {
			return errors.New("exit status 1")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		switch args[0] {
		case "recon":
			var cov []string
			for i := 1; i <= f.units; i++ {
				cov = append(cov, fmt.Sprintf(`{"id":"u%d","status":"planned"}`, i))
			}
			cov = append(cov, `{"id":"ux","status":"blocked"}`)
			f.reports[dir] = `{"coverage":[` + strings.Join(cov, ",") + `]}`
		case "hunt":
			f.reports[dir] = f.huntReport(dir, log, args)
		case "experiment":
			id := flagVal(args, "-candidate")
			f.reports[dir] = fmt.Sprintf(`{"reproductions":[{"candidate_id":%q,"outcome":"reproduced","reason":"every candidate case violated"}]}`, id)
		case "validate":
			f.reports[dir] = `{"budget":{"settled_usd":"0.04"}}`
		}
	case "intake":
		return os.MkdirAll(flagVal(args, "-out"), 0o755)
	case "export":
		if flagVal(args, "-verify") != "" {
			return nil
		}
		dir := flagVal(args, "-out")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		findings := []map[string]string{}
		validated, experimented := map[string]bool{}, map[string]bool{}
		for i, a := range args {
			if a != "-run" {
				continue
			}
			base := filepath.Base(args[i+1])
			if strings.HasPrefix(base, "val-") {
				validated[strings.TrimPrefix(base, "val-")] = true
			}
			if strings.HasPrefix(base, "exp-") {
				experimented[strings.TrimPrefix(base, "exp-")] = true
			}
		}
		for _, id := range f.huntCands[flagVal(args, "-hunt")] {
			label, repro := "needs_validation", "not_run"
			if experimented[shortID(id)] {
				repro = "reproduced"
			}
			if validated[shortID(id)] && f.labels[id] != "" {
				label = f.labels[id]
			}
			findings = append(findings, map[string]string{"candidate_id": id, "label": label, "root_cause": f.rootCause[id], "reproduction": repro})
		}
		b, _ := json.Marshal(map[string]any{"findings": findings})
		return os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
	default:
		f.t.Errorf("unexpected command %v", args)
		return fmt.Errorf("unexpected command %v", args)
	}
	return nil
}

func (f *fakeExec) Output(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reports[flagVal(args, "-state")]
	if !ok {
		return nil, fmt.Errorf("no report for %v", args)
	}
	return []byte(r), nil
}

const candA = "sha256:aaaaaaaa11111111"
const candB = "sha256:bbbbbbbb22222222"

func (f *fakeExec) huntReport(dir, log string, args []string) string {
	if f.huntFails || (f.huntFailsLog != nil && f.huntFailsLog(log)) {
		return `{"candidates":null,"tasks":[{"id":"hunt-001","status":"failed"},{"id":"hunt-002","status":"failed"}],"coverage":[]}`
	}
	unit := func(m, st string) string {
		c, _ := json.Marshal([]string{"repo", m, "x"})
		return fmt.Sprintf(`{"canonical":%q,"status":%q}`, c, st)
	}
	var cands, hist []string
	settled := "0.50"
	if flagVal(args, "-intake") != "" {
		cands, hist, settled = []string{candA, candB}, []string{"u1"}, "0.97"
	} else {
		f.waves++
		id := fmt.Sprintf("sha256:w%07d", f.waves)
		f.rootCause[id] = fmt.Sprintf("src/main/java/p/Other.java:%d-%d (sha256:z)", f.waves, f.waves)
		cands = []string{id}
		for i, a := range args {
			if a == "-unit" {
				hist = append(hist, args[i+1])
			}
		}
	}
	if flagVal(args, "-offline") != "" || contains(args, "-offline") {
		cands, settled = nil, "0"
	}
	f.huntCands[dir] = cands
	var cj, hj []string
	for _, c := range cands {
		cj = append(cj, fmt.Sprintf(`{"id":%q}`, c))
	}
	for _, h := range hist {
		hj = append(hj, fmt.Sprintf(`{"unit_id":%q,"status":"checked"}`, h))
	}
	return `{"candidates":[` + strings.Join(cj, ",") + `],"tasks":[{"id":"hunt-001","status":"completed"}],` +
		`"coverage":[` + unit("p.Backend#get(Ljava/lang/String;)V", "planned") + `,` + unit("p.Backend#add()V", "deferred") + `],` +
		`"coverage_history":[` + strings.Join(hj, ",") + `],"budget":{"settled_usd":"` + settled + `"}}`
}

func contains(args []string, s string) bool {
	for _, a := range args {
		if a == s {
			return true
		}
	}
	return false
}

// fixture writes a one-library series with two CVEs on the LDAP property;
// the full scan is limited to LDAP and markup, two units per wave.
func fixture(t *testing.T) (*Series, string) {
	t.Helper()
	d := t.TempDir()
	work := filepath.Join(d, "prepared")
	must(t, os.MkdirAll(work, 0o755))
	ix := &sourceindex.Index{SchemaVersion: sourceindex.Schema, Entries: index().Entries}
	must(t, ix.Save(filepath.Join(work, "source-index.json")))
	must(t, os.MkdirAll(filepath.Join(d, "lib", "advisories"), 0o755))
	for _, id := range []string{"CVE-2099-0001", "CVE-2022-45046"} {
		must(t, os.WriteFile(filepath.Join(d, "lib", "advisories", id+".txt"), []byte("LdapBackend builds a filter from the principal name."), 0o644))
		must(t, os.WriteFile(filepath.Join(d, "lib", id+".patch"), []byte(patch), 0o644))
	}
	must(t, os.WriteFile(filepath.Join(d, "budget.json"), []byte(`{"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "1.00",
    "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 4, "max_tokens": 400000, "wall_time_seconds": 600}`), 0o644))
	must(t, os.WriteFile(filepath.Join(d, "lib", "package.json"), []byte(`{
  "library": "Example LDAP backend", "coordinates": "org.example:ldap:1.0",
  "repository": "https://example.org/ldap", "commit": "0123456789abcdef0123456789abcdef01234567",
  "cves": [{"id": "CVE-2099-0001", "advisory": "advisories/CVE-2099-0001.txt"},
           {"id": "CVE-2022-45046", "advisory": "advisories/CVE-2022-45046.txt"}]}`), 0o644))
	must(t, os.WriteFile(filepath.Join(d, "series.json"), []byte(`{
  "schema_version": "tekmerion-bench-series-1",
  "ariadne": "/bin/ariadne", "hunt_model": "hunt.json", "validate_model": "val.json",
  "prices": "pricing.json", "validate_budget": "budget.json", "external_tool": "mythos",
  "scan_wave_units": 2,
  "confirmation_budget": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "3.00",
    "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 20, "max_tokens": 2000000, "wall_time_seconds": 2400},
  "libraries": [{"id": "ldap", "package": "lib/package.json", "prepared_work": "prepared",
    "scan_properties": ["ldap-filter-injection", "markup-injection"],
    "cves": {"CVE-2099-0001": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2099-0001.patch"},
             "CVE-2022-45046": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2022-45046.patch"}}}]}`), 0o644))
	s, err := LoadSeries(filepath.Join(d, "series.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s, filepath.Join(d, "out")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFake(t *testing.T) *fakeExec {
	return &fakeExec{t: t, refuse: map[string]bool{candB: true}, reports: map[string]string{}, huntCands: map[string][]string{}, units: 5, args: map[string][]string{},
		rootCause: map[string]string{candA: "src/main/java/p/Backend.java:21-21 (sha256:x)", candB: "src/main/java/p/Backend.java:45-45 (sha256:y)"},
		labels:    map[string]string{candA: "confirmed", "sha256:w0000001": "confirmed"}}
}

func count(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

func TestRunnerPaidAndResume(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	f.validateFails = true
	s.Libraries[0].HuntModel = "/models/glm.json"
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	err := r.RunAll(context.Background())
	if log, _ := os.ReadFile(filepath.Join(out, "ldap", "CVE-2099-0001", "hunt.log")); !strings.Contains(string(log), "-model /models/glm.json") {
		t.Fatalf("library hunt_model not used: %s", log)
	}
	if err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("a failed validation must leave the CVE unfinished, got %v", err)
	}
	// One Recon per property (LDAP shared by both CVEs and the scan, markup
	// for the scan); 2 guided Hunts; LDAP scan: 5 planned - u1 guided = 4
	// units = 2 waves; markup: 5 units = 3 waves.
	if count(f.calls, "recon") != 2 || count(f.calls, "hunt") != 7 || count(f.calls, "experiment") != 9 || count(f.calls, "validate") != 7 {
		t.Fatalf("calls %v", f.calls)
	}
	if !contains(f.args["recon"], "-property") {
		t.Fatalf("recon without -property: %v", f.args["recon"])
	}
	var rec CVERun
	if _, err := loadRecord(filepath.Join(out, "ldap", "CVE-2022-45046", "run.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.HoldOuts) != 1 || !strings.HasSuffix(rec.Recon, "recon-ldap-filter-injection") || rec.SpecSource != "default" || rec.HuntCost != "0.97" {
		t.Fatalf("record %+v", rec)
	}
	if rec.Candidates[1].Refused == "" || !strings.Contains(rec.Candidates[1].Refused, "proposed a harness") {
		t.Fatalf("refusal not recorded: %+v", rec.Candidates)
	}
	var sr ScanRun
	if _, err := loadRecord(filepath.Join(out, "ldap", "scan", "scan.json"), &sr); err != nil {
		t.Fatal(err)
	}
	if len(sr.Properties) != 2 || sr.Properties[0].Guided != 1 || len(sr.Properties[0].Waves) != 2 || sr.Properties[0].Waves[0].Units[0] != "u2" || sr.Properties[0].SpecSource != "default" {
		t.Fatalf("scan %+v", sr.Properties)
	}
	wave := f.args["hunt"]
	if !contains(wave, "-unit") || flagVal(wave, "-max-units") != "1" || flagVal(wave, "-budget") == "" {
		t.Fatalf("last wave args %v", wave)
	}
	spec, _ := os.ReadFile(sr.Properties[0].Spec)
	if strings.Contains(string(spec), "corrected") {
		t.Fatal("a scan spec must have no corrected control")
	}

	// Rerun: only the validations and exports are redone.
	f.validateFails = false
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "validate") != 7 || count(f.calls, "export") != 14 || len(f.calls) != 21 {
		t.Fatalf("resume ran %v", f.calls)
	}
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil || len(f.calls) != 0 {
		t.Fatalf("finished series reran %v (%v)", f.calls, err)
	}

	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	lib := rep.Libraries[0]
	// candB (refused) plus 5 wave candidates locate no CVE; wave 1 confirmed.
	if rep.Totals.CVEs != 2 || rep.Totals.TProven != 2 || lib.TExtra != 6 || lib.TExtraConfirmed != 1 || lib.TExtraReproduced != 5 || rep.Totals.CostUSD != "4.72" {
		t.Fatalf("totals %+v / library %+v", rep.Totals, lib)
	}
	if rep.CVEs[0].Stage != StageProven || !rep.CVEs[1].HeldOut || rep.CVEs[0].External != nil || rep.CVEs[0].CostUSD != "1.010000000" {
		t.Fatalf("rows %+v", rep.CVEs)
	}
	if lib.Scan[0].Planned != 5 || lib.Scan[0].Hunted != 4 || lib.Scan[1].Hunted != 5 || lib.Scan[0].Confirmed != 1 {
		t.Fatalf("scan coverage %+v", lib.Scan)
	}
	var md bytes.Buffer
	must(t, rep.WriteMarkdown(&md))
	for _, want := range []string{"| ldap | CVE-2099-0001 | ldap-filter-injection | proven | yes | yes | yes | yes | 1.01 | — | — | default |", "(held-out exemplar)", "experiment refused",
		"| ldap | 7 | 6 | 5 | 1 | 4.72 / 20.00 | not yet |", "| ldap-filter-injection | 0 | 0 | 5 | 1 | 4 | 2 | 2 | 1 | default |", "src/main/java/p/Other.java:1-1 — confirmed"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md.String())
		}
	}
}

// TestRunnerLibraryBudget: every paid step of a library draws on one budget;
// when it is spent the validation and the scan stop, and the records say so.
func TestRunnerLibraryBudget(t *testing.T) {
	s, out := fixture(t)
	s.Libraries[0].BudgetUSD = "2.00"
	f := newFake(t)
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// CVE 1: Hunt 0.97 + validation 0.04; CVE 2: Hunt 0.97, then 0.02 left.
	if count(f.calls, "hunt") != 2 || count(f.calls, "validate") != 1 {
		t.Fatalf("calls %v", f.calls)
	}
	var rec CVERun
	if _, err := loadRecord(filepath.Join(out, "ldap", "CVE-2022-45046", "run.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.Candidates[0].BudgetNote, "library budget spent") {
		t.Fatalf("validation budget note missing: %+v", rec.Candidates)
	}
	var sr ScanRun
	if _, err := loadRecord(filepath.Join(out, "ldap", "scan", "scan.json"), &sr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sr.Exhausted, "before wave ldap-filter-injection-w01") {
		t.Fatalf("scan exhaustion not recorded: %q", sr.Exhausted)
	}
	// The confirmation budget given to CVE 2's Hunt was capped to what was left.
	raw, _ := os.ReadFile(filepath.Join(out, "ldap", "CVE-2022-45046", "intake.json"))
	if !strings.Contains(string(raw), `"limit_usd": "0.990000000"`) {
		t.Fatalf("intake budget not capped: %s", raw)
	}
	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	var md bytes.Buffer
	must(t, rep.WriteMarkdown(&md))
	if !strings.Contains(md.String(), "stopped: library budget spent") || !strings.Contains(md.String(), "1.98 / 2.00") {
		t.Fatalf("markdown:\n%s", md.String())
	}
}

func TestRunnerStopsWhenGatewayRefuses(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	f.huntFails = true
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	err := r.RunAll(context.Background())
	if !errors.Is(err, ErrHuntRefused) {
		t.Fatalf("want ErrHuntRefused, got %v", err)
	}
	if count(f.calls, "hunt") != 1 {
		t.Fatalf("series went on after a refused Hunt: %v", f.calls)
	}
	var rec CVERun
	if _, err := loadRecord(filepath.Join(out, "ldap", "CVE-2099-0001", "run.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Steps["hunt"] {
		t.Fatal("a refused Hunt must not be marked done")
	}
	// The key is fixed: the rerun redoes the intake and the Hunt.
	f.huntFails = false
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "hunt") != 7 || count(f.calls, "intake") != 2 {
		t.Fatalf("rerun calls %v", f.calls)
	}
}

func TestRunnerOfflineAndModeGuard(t *testing.T) {
	s, out := fixture(t)
	f := newFake(t)
	r := &Runner{Series: s, Out: out, Mode: ModeOffline, Exec: f, Only: []string{"ldap/CVE-2099-0001"}}
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "experiment") != 0 || count(f.calls, "recon") != 1 || count(f.calls, "hunt") != 1 {
		t.Fatalf("offline calls %v", f.calls)
	}
	// The guided Hunt wave takes the series default size.
	if g := f.args["hunt"]; !contains(g, "-intake") || flagVal(g, "-max-units") != strconv.Itoa(DefaultGuidedMaxUnits) {
		t.Fatalf("guided hunt args %v", g)
	}
	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.CVEs[0].Stage != StageSelected || rep.CVEs[1].Stage != StageNotRun {
		t.Fatalf("offline stages %s %s", rep.CVEs[0].Stage, rep.CVEs[1].Stage)
	}
	// The whole library offline: Recon and the scan plan, no waves.
	f.calls = nil
	r.Only = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(f.calls, "recon") != 1 || count(f.calls, "hunt") != 1 {
		t.Fatalf("offline library calls %v", f.calls)
	}
	if rep, err = BuildReport(s, out); err != nil {
		t.Fatal(err)
	}
	if sc := rep.Libraries[0].Scan; len(sc) != 2 || sc[1].Planned != 5 || sc[1].Hunted != 0 {
		t.Fatalf("offline scan plan %+v", sc)
	}
	r.Mode = ModePaid
	if err := r.RunAll(context.Background()); err == nil || !strings.Contains(err.Error(), "offline run") {
		t.Fatalf("mixing modes must be refused, got %v", err)
	}
}

func TestReportScoresExternalSARIF(t *testing.T) {
	s, out := fixture(t)
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"mythos","rules":[{"id":"ldap","properties":{"tags":["CWE-90"]}}]}},"results":[
 {"ruleId":"ldap","message":{"text":"filter"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/main/java/p/Backend.java"},"region":{"startLine":22}}}]},
 {"ruleId":"ldap","message":{"text":"other"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/main/java/p/Other.java"},"region":{"startLine":5}}}]}]}]}`
	p := filepath.Join(filepath.Dir(out), "mythos.sarif")
	must(t, os.WriteFile(p, []byte(sarif), 0o644))
	s.Libraries[0].ExternalSARIF = p
	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Totals.ExternalLocated != 2 || rep.Totals.ExternalCVEs != 2 || rep.Libraries[0].ExternalExtra != 1 || rep.CVEs[0].Stage != StageNotRun {
		t.Fatalf("report %+v / %+v", rep.Totals, rep.Libraries)
	}
}

func TestSeriesValidation(t *testing.T) {
	s, _ := fixture(t)
	dir := filepath.Dir(s.Path("series.json"))
	raw, _ := os.ReadFile(s.Path("series.json"))
	cases := map[string]struct{ from, to, want string }{
		"unknown property":  {`"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2099-0001.patch"`, `"property": "nope", "fix_patch": "lib/CVE-2099-0001.patch"`, "not a catalogue property"},
		"missing organiser": {`"CVE-2022-45046": {"property": "ldap-filter-injection", "fix_patch": "lib/CVE-2022-45046.patch"}`, `"CVE-2000-0001": {"property": "ldap-filter-injection", "fix_patch": "x"}`, "no organiser entry"},
		"no prepared input": {`"prepared_work": "prepared",`, ``, "give prepared_work"},
		"no fix":            {`"fix_patch": "lib/CVE-2099-0001.patch"`, `"fix_patch": ""`, "fix_patch is required"},
		"guided wave":       {`"scan_wave_units": 2,`, `"scan_wave_units": 2, "guided_max_units": 65,`, "guided_max_units must be 1..64"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, "bad.json")
			must(t, os.WriteFile(p, []byte(strings.Replace(string(raw), c.from, c.to, 1)), 0o644))
			if _, err := LoadSeries(p); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestDefaultExperimentSpec(t *testing.T) {
	for _, prop := range []string{"markup-injection", "log-and-header-injection", "query-injection", "ldap-filter-injection", "xpath-injection", "open-redirect"} {
		s, _, err := DefaultExperimentSpec(prop, "/fix.patch")
		if err != nil {
			t.Fatalf("%s: %v", prop, err)
		}
		if s.HarnessFrom != "candidate" || s.Correction.Patch != "/fix.patch" || len(s.Cases) != 4 {
			t.Fatalf("%s: %+v", prop, s)
		}
		scan, _, err := DefaultExperimentSpec(prop, "")
		if err != nil || scan.Correction != nil || len(scan.Cases) != 2 {
			t.Fatalf("%s scan spec: %+v %v", prop, scan, err)
		}
	}
	if _, _, err := DefaultExperimentSpec("trust-verification", "/fix.patch"); err == nil {
		t.Fatal("a non-structural oracle has no default spec")
	}
	// object-exposure (O9) is non-structural but has a default spec: it plants
	// no marker and sets expose_runtime_type so a candidate's own getter
	// harness prints the resolved object's runtime type for the oracle.
	o9, ctx, err := DefaultExperimentSpec("property-path-reflection", "")
	if err != nil {
		t.Fatal(err)
	}
	if o9.Oracle != "object-exposure" || !o9.ExposeRuntimeType || o9.HarnessFrom != "candidate" || len(o9.Cases) != 2 {
		t.Fatalf("object-exposure default spec: %+v", o9)
	}
	if ctx != "a JavaBean property path" {
		t.Fatalf("object-exposure context = %q", ctx)
	}
	for _, c := range o9.Cases {
		for _, a := range c.Args {
			if strings.Contains(a, "{{marker}}") {
				t.Fatalf("object-exposure case %s carries a marker: %q", c.ID, a)
			}
		}
	}
	if err := o9.Validate(); err != nil {
		t.Fatalf("object-exposure default spec invalid: %v", err)
	}

	// file-read-confinement (canary-disclosure) has a property-keyed default
	// payload: a literal confinement-escape path, no marker, harness from the
	// candidate. The breakout case climbs to the planted canary.
	frc, ctx, err := DefaultExperimentSpec("file-read-confinement", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if frc.Oracle != "canary-disclosure" || frc.ExposeRuntimeType || !frc.SurfaceDisclosure || frc.HarnessFrom != "candidate" || len(frc.Cases) != 4 {
		t.Fatalf("file-read-confinement default spec: %+v", frc)
	}
	if ctx != "a path read under a base directory" {
		t.Fatalf("file-read-confinement context = %q", ctx)
	}
	var breakout string
	for _, c := range frc.Cases {
		for _, a := range c.Args {
			if strings.Contains(a, "{{marker}}") {
				t.Fatalf("canary case %s carries a marker: %q", c.ID, a)
			}
		}
		if c.ID == "breakout" {
			breakout = c.Args[0]
		}
	}
	if !strings.Contains(breakout, "../") || !strings.HasSuffix(breakout, "/canary/secret") {
		t.Fatalf("breakout payload does not escape to the canary: %q", breakout)
	}
	if err := frc.Validate(); err != nil {
		t.Fatalf("file-read-confinement default spec invalid: %v", err)
	}
	// xml-external-entity (canary-disclosure) is the second O2 property: its
	// breakout is an XML document declaring an external entity at the canary.
	xxe, xctx, err := DefaultExperimentSpec("xml-external-entity", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if xxe.Oracle != "canary-disclosure" || !xxe.SurfaceDisclosure || xxe.HarnessFrom != "candidate" || len(xxe.Cases) != 4 {
		t.Fatalf("xml-external-entity default spec: %+v", xxe)
	}
	if xctx != "an XML document parsed with external entities enabled" {
		t.Fatalf("xml-external-entity context = %q", xctx)
	}
	var xBreak string
	for _, c := range xxe.Cases {
		if c.ID == "breakout" {
			xBreak = c.Args[0]
		}
	}
	if !strings.Contains(xBreak, "<!ENTITY") || !strings.Contains(xBreak, "file:///canary/secret") {
		t.Fatalf("xxe breakout payload has no external entity at the canary: %q", xBreak)
	}
	if err := xxe.Validate(); err != nil {
		t.Fatalf("xml-external-entity default spec invalid: %v", err)
	}
	// command-execution (filesystem-escape, O1) has a property-keyed default:
	// a shell-injection value that creates a file outside the confinement
	// directory, detected by the filesystem-escape oracle.
	cmd, cctx, err := DefaultExperimentSpec("command-execution", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Oracle != "filesystem-escape" || cmd.SurfaceDisclosure || cmd.HarnessFrom != "candidate" || len(cmd.Cases) != 4 {
		t.Fatalf("command-execution default spec: %+v", cmd)
	}
	if cctx != "a value interpolated into a shell command line" {
		t.Fatalf("command-execution context = %q", cctx)
	}
	var cBreak string
	for _, c := range cmd.Cases {
		if c.ID == "breakout" {
			cBreak = c.Args[0]
		}
	}
	if !strings.Contains(cBreak, "/tmp/") {
		t.Fatalf("command-execution breakout does not create a file outside confinement: %q", cBreak)
	}
	if err := cmd.Validate(); err != nil {
		t.Fatalf("command-execution default spec invalid: %v", err)
	}
	// file-confinement (filesystem-escape, O1): a zip-slip entry name plus
	// an entry body, so an archive harness builds one entry (name, body) and
	// a string harness reads the path as arg 0.
	fc, fctx, err := DefaultExperimentSpec("file-confinement", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if fc.Oracle != "filesystem-escape" || fc.SurfaceDisclosure || fc.HarnessFrom != "candidate" || len(fc.Cases) != 4 {
		t.Fatalf("file-confinement default spec: %+v", fc)
	}
	if fctx != "a path or archive entry name written under a base directory" {
		t.Fatalf("file-confinement context = %q", fctx)
	}
	for _, c := range fc.Cases {
		if len(c.Args) != 2 || c.Args[1] == "" {
			t.Fatalf("file-confinement case %s must carry (entry name, entry body), got %q", c.ID, c.Args)
		}
		escapes := strings.HasPrefix(c.Args[0], "../") && strings.Contains(c.Args[0], "/tmp/")
		if want := c.ID == "breakout" || c.ID == "corrected-breakout"; escapes != want {
			t.Fatalf("file-confinement case %s escape=%v, want %v: %q", c.ID, escapes, want, c.Args[0])
		}
	}
	if err := fc.Validate(); err != nil {
		t.Fatalf("file-confinement default spec invalid: %v", err)
	}
	// Single-value defaults keep one argument.
	if len(cmd.Cases[0].Args) != 1 {
		t.Fatalf("command-execution cases must keep one argument, got %q", cmd.Cases[0].Args)
	}

	// Non-defaulted properties remain explicitly hand-spec only.
	for _, prop := range []string{"expression-injection", "trust-verification", "credential-check", "crypto-misuse"} {
		if _, _, err := DefaultExperimentSpec(prop, "/fix.patch"); err == nil {
			t.Errorf("%s should remain hand-spec only (no default spec)", prop)
		}
	}

	// outbound-request (loopback-listener, O3): benign non-loopback URL vs {{endpoint}}.
	o3, o3ctx, err := DefaultExperimentSpec("outbound-request", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if o3.Oracle != "loopback-listener" || o3.HarnessFrom != "candidate" || len(o3.Cases) != 4 {
		t.Fatalf("outbound-request default spec: %+v", o3)
	}
	if o3ctx == "" || o3.Cases[0].Args[0] != "https://example.invalid/ok" || o3.Cases[1].Args[0] != experiment.EndpointPlaceholder {
		t.Fatalf("outbound-request args: %+v (ctx=%q)", o3.Cases, o3ctx)
	}
	if err := o3.Validate(); err != nil {
		t.Fatalf("outbound-request default spec invalid: %v", err)
	}
	zero := 0
	lit := "http://constant.invalid"
	if err := o3.CheckTemplate(&harness.Template{Input: "string", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "fetch", Args: []harness.Value{{Arg: &zero}}}}); err != nil {
		t.Fatalf("O3 template reading arg 0 rejected: %v", err)
	}
	if err := o3.CheckTemplate(&harness.Template{Input: "string", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "fetch", Args: []harness.Value{{Ref: "endpoint"}}}}); err != nil {
		t.Fatalf("O3 template using ref endpoint rejected: %v", err)
	}
	if err := o3.CheckTemplate(&harness.Template{Input: "string", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "fetch", Args: []harness.Value{{String: &lit}}}}); err == nil {
		t.Fatal("O3 template ignoring endpoint and arg 0 accepted")
	}

	// unsafe-deserialization (evaluation-sentinel, O4): "benign" vs "sentinel" via sentinel-bytes.
	o4, o4ctx, err := DefaultExperimentSpec("unsafe-deserialization", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if o4.Oracle != "evaluation-sentinel" || o4.HarnessFrom != "candidate" || len(o4.Cases) != 4 {
		t.Fatalf("unsafe-deserialization default spec: %+v", o4)
	}
	if o4ctx == "" || o4.Cases[0].Args[0] != "benign" || o4.Cases[1].Args[0] != "sentinel" {
		t.Fatalf("unsafe-deserialization args: %+v (ctx=%q)", o4.Cases, o4ctx)
	}
	if err := o4.Validate(); err != nil {
		t.Fatalf("unsafe-deserialization default spec invalid: %v", err)
	}
	if err := o4.CheckTemplate(&harness.Template{Input: "sentinel-bytes", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "read", Args: []harness.Value{{Ref: "input"}}}}); err != nil {
		t.Fatalf("O4 sentinel-bytes template rejected: %v", err)
	}
	if err := o4.CheckTemplate(&harness.Template{Input: "raw-bytes", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "read", Args: []harness.Value{{Ref: "input"}}}}); err == nil {
		t.Fatal("O4 non-sentinel-bytes template accepted for unsafe-deserialization")
	}

	// resource-exhaustion (bounded-measurement, O7): scaled cases (1, 2, 4) requiring scaled_int or measure_allocation.
	o7, o7ctx, err := DefaultExperimentSpec("resource-exhaustion", "/fix.patch")
	if err != nil {
		t.Fatal(err)
	}
	if o7.Oracle != "bounded-measurement" || o7.HarnessFrom != "candidate" || len(o7.Cases) != 7 || o7ctx == "" {
		t.Fatalf("resource-exhaustion default spec: %+v (ctx=%q)", o7, o7ctx)
	}
	if err := o7.Validate(); err != nil {
		t.Fatalf("resource-exhaustion default spec invalid: %v", err)
	}
	o7scan, _, err := DefaultExperimentSpec("resource-exhaustion", "")
	if err != nil || o7scan.Correction != nil || len(o7scan.Cases) != 4 {
		t.Fatalf("resource-exhaustion scan spec: %+v %v", o7scan, err)
	}
	base := int64(100)
	if err := o7.CheckTemplate(&harness.Template{Input: "string", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "run", Args: []harness.Value{{ScaledInt: &base}}}}); err != nil {
		t.Fatalf("O7 scaled_int template rejected: %v", err)
	}
	if err := o7.CheckTemplate(&harness.Template{Input: "string", MeasureAllocation: true, Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "run", Args: []harness.Value{{Arg: &zero}}}}); err != nil {
		t.Fatalf("O7 measure_allocation template rejected: %v", err)
	}
	if err := o7.CheckTemplate(&harness.Template{Input: "string", Setup: harness.Setup{Class: "p.C", Static: true}, Call: harness.Call{Method: "run", Args: []harness.Value{{Arg: &zero}}}}); err == nil {
		t.Fatal("O7 non-scaling candidate template accepted without refusal")
	}
}

func multiLibFixture(t *testing.T, count int) (*Series, string) {
	t.Helper()
	d := t.TempDir()
	work := filepath.Join(d, "prepared")
	must(t, os.MkdirAll(work, 0o755))
	ix := &sourceindex.Index{SchemaVersion: sourceindex.Schema, Entries: index().Entries}
	must(t, ix.Save(filepath.Join(work, "source-index.json")))
	must(t, os.WriteFile(filepath.Join(d, "budget.json"), []byte(`{"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "1.00",
    "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 4, "max_tokens": 400000, "wall_time_seconds": 600}`), 0o644))
	var libs []string
	for i := 1; i <= count; i++ {
		id := fmt.Sprintf("lib%d", i)
		cve := fmt.Sprintf("CVE-2099-%04d", i)
		must(t, os.MkdirAll(filepath.Join(d, id, "advisories"), 0o755))
		must(t, os.WriteFile(filepath.Join(d, id, "advisories", cve+".txt"), []byte("LdapBackend builds a filter from the principal name."), 0o644))
		must(t, os.WriteFile(filepath.Join(d, id, cve+".patch"), []byte(patch), 0o644))
		must(t, os.WriteFile(filepath.Join(d, id, "package.json"), []byte(fmt.Sprintf(`{
  "library": "Example %s", "coordinates": "org.example:%s:1.0",
  "repository": "https://example.org/%s", "commit": "0123456789abcdef0123456789abcdef01234567",
  "cves": [{"id": %q, "advisory": "advisories/%s.txt"}]}`, id, id, id, cve, cve)), 0o644))
		libs = append(libs, fmt.Sprintf(`{"id": %q, "package": "%s/package.json", "prepared_work": "prepared",
    "scan_properties": ["ldap-filter-injection"],
    "cves": {%q: {"property": "ldap-filter-injection", "fix_patch": "%s/%s.patch"}}}`, id, id, cve, id, cve))
	}
	must(t, os.WriteFile(filepath.Join(d, "series.json"), []byte(fmt.Sprintf(`{
  "schema_version": "tekmerion-bench-series-1",
  "ariadne": "/bin/ariadne", "hunt_model": "hunt.json", "validate_model": "val.json",
  "prices": "pricing.json", "validate_budget": "budget.json", "external_tool": "mythos",
  "scan_wave_units": 2, "hunt_workers": 4,
  "confirmation_budget": {"schema_version": "tekmerion-budget-1", "currency": "USD", "limit_usd": "3.00",
    "validation_reserve_usd": "0", "reporting_reserve_usd": "0", "max_requests": 20, "max_tokens": 2000000, "wall_time_seconds": 2400},
  "libraries": [%s]}`, strings.Join(libs, ","))), 0o644))
	s, err := LoadSeries(filepath.Join(d, "series.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s, filepath.Join(d, "out")
}

func TestRunnerConcurrentWorkersAndResume(t *testing.T) {
	s, out := multiLibFixture(t, 4)
	f := newFake(t)
	f.validateFails = true
	var inFlight, maxInFlight atomic.Int32
	gate := make(chan struct{})
	var arrived atomic.Int32
	f.onRun = func(ctx context.Context, _ string, args []string) error {
		if args[0] != "recon" {
			return nil
		}
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if arrived.Add(1) == 4 {
			close(gate)
		}
		select {
		case <-gate:
			return nil
		case <-time.After(2 * time.Second):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var logBuf bytes.Buffer
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f, Log: &logBuf, Workers: 4}
	err := r.RunAll(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("expected unfinished error on failed validations, got %v", err)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent execution across libraries, max in-flight = %d", maxInFlight.Load())
	}
	// hunt_workers: 4 must be forwarded as -workers 4 to hunt.
	if got := flagVal(f.args["hunt"], "-workers"); got != "4" {
		t.Fatalf("hunt -workers = %q, want 4 (args: %v)", got, f.args["hunt"])
	}
	// Every log line carries its library prefix.
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if !strings.HasPrefix(line, "lib") {
			t.Errorf("log line missing library prefix: %q", line)
		}
	}
	// Resume with Workers: 4 completes cleanly with only validations and exports.
	f.onRun = nil
	f.validateFails = false
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if count(f.calls, "hunt") != 0 || count(f.calls, "recon") != 0 {
		t.Fatalf("resume reran completed steps: %v", f.calls)
	}
	// Idempotent rerun does nothing.
	f.calls = nil
	if err := r.RunAll(context.Background()); err != nil || len(f.calls) != 0 {
		t.Fatalf("finished series reran %v (%v)", f.calls, err)
	}
}

func TestRunnerConcurrentErrHuntRefusedCancelsSiblings(t *testing.T) {
	s, out := multiLibFixture(t, 4)
	f := newFake(t)
	f.huntFailsLog = func(log string) bool {
		return strings.Contains(log, string(filepath.Separator)+"lib1"+string(filepath.Separator))
	}
	var cancelled atomic.Int32
	siblingInHunt := make(chan struct{})
	var once sync.Once
	f.onRun = func(ctx context.Context, log string, args []string) error {
		if args[0] != "hunt" {
			return nil
		}
		if strings.Contains(log, string(filepath.Separator)+"lib1"+string(filepath.Separator)) {
			select {
			case <-siblingInHunt:
			case <-time.After(2 * time.Second):
			}
			return nil
		}
		once.Do(func() { close(siblingInHunt) })
		select {
		case <-ctx.Done():
			cancelled.Add(1)
			return ctx.Err()
		case <-time.After(2 * time.Second):
			return nil
		}
	}
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f, Workers: 4}
	err := r.RunAll(context.Background())
	if !errors.Is(err, ErrHuntRefused) {
		t.Fatalf("want ErrHuntRefused, got %v", err)
	}
	if cancelled.Load() == 0 {
		t.Fatal("expected sibling library contexts to be cancelled on ErrHuntRefused")
	}
}

func TestGuidedMaxUnitsForwarded(t *testing.T) {
	s, out := fixture(t)
	s.GuidedMaxUnits = 16
	f := newFake(t)
	r := &Runner{Series: s, Out: out, Mode: ModeOffline, Exec: f, Only: []string{"ldap/CVE-2099-0001"}}
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := f.args["hunt"]; flagVal(g, "-max-units") != "16" {
		t.Fatalf("guided hunt args %v", g)
	}
}

func TestRunnerWorkersValidation(t *testing.T) {
	s, out := fixture(t)
	for _, w := range []int{-1, MaxWorkers + 1} {
		r := &Runner{Series: s, Out: out, Mode: ModeOffline, Exec: newFake(t), Workers: w}
		if err := r.RunAll(context.Background()); err == nil {
			t.Errorf("Workers=%d accepted", w)
		}
	}
}

func TestReconCalleesModes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		seriesMode  string
		libMode     string
		wantLDAP    bool
		wantMarkup  bool
		wantLibMode string
	}{
		{"default off", "", "", false, false, ReconCalleesOff},
		{"explicit off", ReconCalleesOff, "", false, false, ReconCalleesOff},
		{"guided", ReconCalleesGuided, "", true, false, ReconCalleesGuided},
		{"all", ReconCalleesAll, "", true, true, ReconCalleesAll},
		{"library override", ReconCalleesOff, ReconCalleesGuided, true, false, ReconCalleesGuided},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, out := fixture(t)
			s.ReconCallees = tc.seriesMode
			s.Libraries[0].ReconCallees = tc.libMode
			f := newFake(t)
			reconArgs := map[string][]string{}
			var mu sync.Mutex
			f.onRun = func(_ context.Context, _ string, args []string) error {
				if args[0] == "recon" {
					mu.Lock()
					reconArgs[flagVal(args, "-property")] = append([]string(nil), args...)
					mu.Unlock()
				}
				return nil
			}
			r := &Runner{Series: s, Out: out, Mode: ModeOffline, Exec: f}
			if err := r.RunAll(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := contains(reconArgs["ldap-filter-injection"], "-callees"); got != tc.wantLDAP {
				t.Errorf("ldap -callees = %v, want %v (args=%v)", got, tc.wantLDAP, reconArgs["ldap-filter-injection"])
			}
			if got := contains(reconArgs["markup-injection"], "-callees"); got != tc.wantMarkup {
				t.Errorf("markup -callees = %v, want %v (args=%v)", got, tc.wantMarkup, reconArgs["markup-injection"])
			}
			var lr LibraryRun
			if _, err := loadRecord(filepath.Join(out, "ldap", "library.json"), &lr); err != nil {
				t.Fatal(err)
			}
			if lr.ReconCallees != tc.wantLibMode {
				t.Errorf("library.json recon_callees = %q, want %q", lr.ReconCallees, tc.wantLibMode)
			}
		})
	}

	// Invalid recon_callees values must be rejected by LoadSeries.
	s, _ := fixture(t)
	dir := filepath.Dir(s.Path("series.json"))
	raw, _ := os.ReadFile(s.Path("series.json"))
	bad := strings.Replace(string(raw), `"scan_wave_units": 2,`, `"scan_wave_units": 2, "recon_callees": "bogus",`, 1)
	p := filepath.Join(dir, "bad-callees.json")
	must(t, os.WriteFile(p, []byte(bad), 0o644))
	if _, err := LoadSeries(p); err == nil || !strings.Contains(err.Error(), "recon_callees") {
		t.Fatalf("invalid recon_callees accepted: %v", err)
	}
}

func TestReportHuntModelAndReconCalleesProvenance(t *testing.T) {
	s, out := multiLibFixture(t, 2)
	dir := filepath.Dir(s.Path("series.json"))
	must(t, os.WriteFile(filepath.Join(dir, "hunt.json"), []byte(`{"model":"anthropic/claude-sonnet-4.6","provider":"anthropic"}`), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "glm.json"), []byte(`{"model":"z-ai/glm-5","provider":"z-ai"}`), 0o644))
	s.Libraries[1].HuntModel = "glm.json"
	s.Libraries[1].ReconCallees = ReconCalleesGuided

	f := newFake(t)
	r := &Runner{Series: s, Out: out, Mode: ModePaid, Exec: f}
	if err := r.RunAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Check persisted run records carry effective hunt_model.
	var cveRec CVERun
	must(t, func() error {
		_, err := loadRecord(filepath.Join(out, "lib2", "CVE-2099-0002", "run.json"), &cveRec)
		return err
	}())
	if cveRec.HuntModel != "z-ai/glm-5 (z-ai)" {
		t.Fatalf("CVERun.HuntModel = %q, want z-ai/glm-5 (z-ai)", cveRec.HuntModel)
	}
	var scanRec ScanRun
	must(t, func() error {
		_, err := loadRecord(filepath.Join(out, "lib2", "scan", "scan.json"), &scanRec)
		return err
	}())
	if scanRec.HuntModel != "z-ai/glm-5 (z-ai)" {
		t.Fatalf("ScanRun.HuntModel = %q, want z-ai/glm-5 (z-ai)", scanRec.HuntModel)
	}

	rep, err := BuildReport(s, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.HuntModel != "anthropic/claude-sonnet-4.6 (anthropic)" || rep.ReconCallees != ReconCalleesOff {
		t.Fatalf("series report provenance: model=%q callees=%q", rep.HuntModel, rep.ReconCallees)
	}
	if rep.Libraries[0].HuntModel != "anthropic/claude-sonnet-4.6 (anthropic)" || rep.Libraries[0].HuntModelOverride || rep.Libraries[0].ReconCallees != ReconCalleesOff {
		t.Fatalf("lib1 provenance: %+v", rep.Libraries[0])
	}
	if rep.Libraries[1].HuntModel != "z-ai/glm-5 (z-ai)" || !rep.Libraries[1].HuntModelOverride || rep.Libraries[1].ReconCallees != ReconCalleesGuided {
		t.Fatalf("lib2 provenance: %+v", rep.Libraries[1])
	}
	if rep.CVEs[0].HuntModelOverride || !rep.CVEs[1].HuntModelOverride || rep.CVEs[1].HuntModel != "z-ai/glm-5 (z-ai)" {
		t.Fatalf("CVE provenance: %+v / %+v", rep.CVEs[0], rep.CVEs[1])
	}

	// JSON round-trip check.
	j, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(j), `"hunt_model_override":true`) || !strings.Contains(string(j), `"recon_callees":"guided"`) {
		t.Fatalf("JSON missing provenance fields: %s", j)
	}

	// Markdown golden checks: default header, lib1 unflagged, lib2 flagged as override + guided.
	var md bytes.Buffer
	must(t, rep.WriteMarkdown(&md))
	got := md.String()
	for _, want := range []string{
		"default Hunt model: anthropic/claude-sonnet-4.6 (anthropic); recon_callees: off.",
		"| anthropic/claude-sonnet-4.6 (anthropic) | off |",
		"| z-ai/glm-5 (z-ai) (override) | guided |",
		"| z-ai/glm-5 (z-ai) (override) |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("markdown lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "anthropic/claude-sonnet-4.6 (anthropic) (override)") {
		t.Errorf("default model falsely flagged as override:\n%s", got)
	}
}

// TestPlannedMethodsCountsOnlyWaveUnits: a unit Recon planned but the bounded
// Hunt wave left out is not "selected"; without history the old rule holds.
func TestPlannedMethodsCountsOnlyWaveUnits(t *testing.T) {
	cov := `"coverage":[` +
		`{"id":"u1","canonical":"[\"repo\",\"p.A#run()V\"]","status":"planned"},` +
		`{"id":"u2","canonical":"[\"repo\",\"p.B#fix()V\"]","status":"planned"},` +
		`{"id":"u3","canonical":"[\"repo\",\"p.C#skip()V\"]","status":"deferred"}]`
	got := plannedMethods([]byte(`{` + cov + `,"coverage_history":[{"unit_id":"u1","task_id":"triage-001"}]}`))
	if !got["p.A#run"] || got["p.B#fix"] || got["p.C#skip"] {
		t.Fatalf("wave methods %v", got)
	}
	got = plannedMethods([]byte(`{` + cov + `}`))
	if !got["p.A#run"] || !got["p.B#fix"] || got["p.C#skip"] {
		t.Fatalf("fallback methods %v", got)
	}
}
