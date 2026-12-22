package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/state"
)

const (
	SeriesSchema  = "tekmerion-bench-series-1"
	PackageSchema = "tekmerion-bench-package-1"

	ReconCalleesOff    = "off"
	ReconCalleesGuided = "guided"
	ReconCalleesAll    = "all"

	// DefaultGuidedMaxUnits is the guided Hunt wave size when the series sets
	// none (the hunt command's own -max-units default).
	DefaultGuidedMaxUnits = 8
)

// Package is the frozen per-library package both tools receive: library,
// pinned source and, per CVE, the advisory text (fix links stripped). It
// carries no fix: the fix is the organiser's and lives in the series.
type Package struct {
	Schema      string       `json:"schema_version,omitempty"`
	Library     string       `json:"library"`
	Coordinates string       `json:"coordinates"`
	Repository  string       `json:"repository"`
	Commit      string       `json:"commit"`
	CVEs        []PackageCVE `json:"cves"`
}

// PackageCVE is one CVE of a package; Advisory is a local text file, relative
// to the package file.
type PackageCVE struct {
	ID       string `json:"id"`
	Advisory string `json:"advisory"`
}

// Series is the organiser's description of a benchmark batch: the shared
// tools and models, and per library the package, how to obtain the prepared
// input, the organiser-only data per CVE (property, fix patch, optional
// experiment spec) and optionally the external tool's SARIF. Relative paths
// resolve against the series file's directory.
type Series struct {
	Schema        string `json:"schema_version"`
	Ariadne       string `json:"ariadne"`
	HuntModel     string `json:"hunt_model"`
	ValidateModel string `json:"validate_model"`
	Prices        string `json:"prices"`
	// ValidateBudget is a tekmerion-budget-1 file applied to every validation.
	ValidateBudget string `json:"validate_budget"`
	// ConfirmationBudget is the Hunt budget written into every CVE intake.
	ConfirmationBudget *state.BudgetConfig `json:"confirmation_budget"`
	// LibraryBudgetUSD caps all paid Tekmerion work on one library: the
	// CVE-guided Hunts, the full scan and every validation (default 20.00).
	LibraryBudgetUSD string `json:"library_budget_usd,omitempty"`
	// ScanBudget is the template for each full-scan Hunt wave; its limit is
	// lowered to what remains of the library budget (default: the
	// confirmation budget).
	ScanBudget *state.BudgetConfig `json:"scan_budget,omitempty"`
	// ScanWaveUnits is the number of Recon units per full-scan Hunt wave
	// (default 16, at most 64).
	ScanWaveUnits int `json:"scan_wave_units,omitempty"`
	// HuntWorkers is the optional per-Hunt wave worker concurrency passed as
	// `hunt -workers N` (0 or 1: sequential; max 8).
	HuntWorkers int `json:"hunt_workers,omitempty"`
	// GuidedMaxUnits bounds each CVE-guided Hunt wave (`hunt -max-units`;
	// default 8, at most 64): the advisory-ranked units it takes.
	GuidedMaxUnits int `json:"guided_max_units,omitempty"`
	// ReconMaxContextBytes, when set, raises every bench Recon's source/API
	// context cap (recon -max-context-bytes), for libraries whose API is too
	// large for the default under some property.
	ReconMaxContextBytes int `json:"recon_max_context_bytes,omitempty"`
	// ReconCallees enables Ariadne cross-class callee closure (`recon -callees`):
	// "off" (default), "guided" (only properties of the library's listed CVEs),
	// or "all" (every Recon property).
	ReconCallees string `json:"recon_callees,omitempty"`
	// ScanPlan chooses the full scan's units by static path to each
	// property's effect calls (recon -scan-entries); default on with
	// DefaultScanPlan.
	ScanPlan *ScanPlanLimits `json:"scan_plan,omitempty"`
	// ExternalTool names the compared tool in reports (default "external").
	ExternalTool string    `json:"external_tool,omitempty"`
	Libraries    []Library `json:"libraries"`

	dir string
}

// Library is one package of the series. Exactly one of PreparedWork and
// (Project, Checkout) says where the prepared input comes from.
type Library struct {
	ID           string `json:"id"`
	Package      string `json:"package"`
	PreparedWork string `json:"prepared_work,omitempty"`
	Project      string `json:"project,omitempty"`
	Checkout     string `json:"checkout,omitempty"`
	// ExternalSARIF is the compared tool's SARIF for this library, scored by
	// bench-report against every CVE of the library.
	ExternalSARIF string `json:"external_sarif,omitempty"`
	// HuntModel overrides the series' Hunt model for this library (a model
	// that does not refuse the library's vulnerability class).
	HuntModel string `json:"hunt_model,omitempty"`
	// ReconCallees overrides the series' recon_callees mode ("off", "guided", "all")
	// for this library.
	ReconCallees string `json:"recon_callees,omitempty"`
	// BudgetUSD overrides the series' library budget for this library.
	BudgetUSD string `json:"budget_usd,omitempty"`
	// ScanProperties limits the full scan to these catalogue properties
	// (default: every property, the CVEs' properties first).
	ScanProperties []string `json:"scan_properties,omitempty"`
	// ScanExperiments maps a property to the organiser's experiment spec for
	// full-scan candidates of that property (default: DefaultExperimentSpec
	// without a correction).
	ScanExperiments map[string]string `json:"scan_experiments,omitempty"`
	// SkipScan runs only the CVE-guided Hunts.
	SkipScan bool                    `json:"skip_scan,omitempty"`
	CVEs     map[string]OrganiserCVE `json:"cves"`

	pkg Package
}

// OrganiserCVE is what only the organiser holds for a CVE: the catalogue
// property chosen from the advisory wording, the fix patch (ground truth and
// the corrected-control build) and, optionally, a hand-written experiment
// spec. Without Experiment the run writes the property's default spec (see
// DefaultExperimentSpec), when the property has one.
type OrganiserCVE struct {
	Property   string `json:"property"`
	FixPatch   string `json:"fix_patch"`
	Experiment string `json:"experiment,omitempty"`
	Skip       bool   `json:"skip,omitempty"`
	Note       string `json:"note,omitempty"`
}

var libIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// LoadSeries reads and validates a series file and every package it names.
func LoadSeries(path string) (*Series, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Series
	if err := jsonx.Decode(raw, &s, false); err != nil {
		return nil, fmt.Errorf("series %s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s.dir = filepath.Dir(abs)
	if err := s.load(); err != nil {
		return nil, fmt.Errorf("series %s: %w", path, err)
	}
	return &s, nil
}

// Path resolves a series-relative path.
func (s *Series) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(s.dir, p)
}

// Tool is the compared tool's name in reports.
func (s *Series) Tool() string {
	if s.ExternalTool == "" {
		return "external"
	}
	return s.ExternalTool
}

func (s *Series) load() error {
	if s.Schema != SeriesSchema {
		return fmt.Errorf("schema_version %q, want %q", s.Schema, SeriesSchema)
	}
	if s.Ariadne == "" || s.HuntModel == "" || s.ValidateModel == "" || s.Prices == "" || s.ValidateBudget == "" {
		return fmt.Errorf("ariadne, hunt_model, validate_model, prices and validate_budget are required")
	}
	if s.ConfirmationBudget == nil {
		return fmt.Errorf("confirmation_budget is required")
	}
	if err := s.ConfirmationBudget.Validate(); err != nil {
		return fmt.Errorf("confirmation_budget: %w", err)
	}
	if s.LibraryBudgetUSD == "" {
		s.LibraryBudgetUSD = DefaultLibraryBudgetUSD
	}
	if m, err := state.ParseMoney(s.LibraryBudgetUSD); err != nil || m <= 0 {
		return fmt.Errorf("library_budget_usd %q must be a positive amount", s.LibraryBudgetUSD)
	}
	if s.ScanBudget == nil {
		b := *s.ConfirmationBudget
		s.ScanBudget = &b
	}
	if err := s.ScanBudget.Validate(); err != nil {
		return fmt.Errorf("scan_budget: %w", err)
	}
	if s.ScanWaveUnits == 0 {
		s.ScanWaveUnits = DefaultScanWaveUnits
	}
	if s.ScanPlan == nil {
		d := DefaultScanPlan
		s.ScanPlan = &d
	}
	if !s.ScanPlan.Off && (s.ScanPlan.Entries < 1 || s.ScanPlan.Entries > 4096 || s.ScanPlan.PerSink < 1 || s.ScanPlan.PerSink > 64 || s.ScanPlan.Exploration < 0 || s.ScanPlan.Exploration > 128) {
		return fmt.Errorf("scan_plan: entries 1..4096, per_sink 1..64, exploration 0..128 (or off)")
	}
	if s.ScanWaveUnits < 1 || s.ScanWaveUnits > 64 {
		return fmt.Errorf("scan_wave_units must be 1..64")
	}
	if s.GuidedMaxUnits == 0 {
		s.GuidedMaxUnits = DefaultGuidedMaxUnits
	}
	if s.GuidedMaxUnits < 1 || s.GuidedMaxUnits > 64 {
		return fmt.Errorf("guided_max_units must be 1..64")
	}
	if s.HuntWorkers < 0 || s.HuntWorkers > MaxWorkers {
		return fmt.Errorf("hunt_workers must be 1..%d", MaxWorkers)
	}
	if s.ReconCallees == "" {
		s.ReconCallees = ReconCalleesOff
	}
	if !validReconCallees(s.ReconCallees) {
		return fmt.Errorf("recon_callees %q must be off, guided or all", s.ReconCallees)
	}
	if len(s.Libraries) == 0 {
		return fmt.Errorf("no libraries")
	}
	seen := map[string]bool{}
	for i := range s.Libraries {
		l := &s.Libraries[i]
		if !libIDPattern.MatchString(l.ID) || seen[l.ID] {
			return fmt.Errorf("library %d: id %q must be unique and match %s", i, l.ID, libIDPattern)
		}
		seen[l.ID] = true
		if l.BudgetUSD != "" {
			if m, err := state.ParseMoney(l.BudgetUSD); err != nil || m <= 0 {
				return fmt.Errorf("library %s: budget_usd %q must be a positive amount", l.ID, l.BudgetUSD)
			}
		}
		if l.ReconCallees != "" && !validReconCallees(l.ReconCallees) {
			return fmt.Errorf("library %s: recon_callees %q must be off, guided or all", l.ID, l.ReconCallees)
		}
		for _, p := range l.ScanProperties {
			if _, err := recon.SelectProperty(p); err != nil || p == "" {
				return fmt.Errorf("library %s: scan property %q is not a catalogue property id", l.ID, p)
			}
		}
		for p := range l.ScanExperiments {
			if _, err := recon.SelectProperty(p); err != nil || p == "" {
				return fmt.Errorf("library %s: scan experiment property %q is not a catalogue property id", l.ID, p)
			}
		}
		if (l.PreparedWork == "") == (l.Project == "" || l.Checkout == "") {
			return fmt.Errorf("library %s: give prepared_work, or project and checkout", l.ID)
		}
		if l.PreparedWork != "" && (l.Project != "" || l.Checkout != "") {
			return fmt.Errorf("library %s: prepared_work excludes project and checkout", l.ID)
		}
		raw, err := os.ReadFile(s.Path(l.Package))
		if err != nil {
			return fmt.Errorf("library %s: %w", l.ID, err)
		}
		if err := jsonx.Decode(raw, &l.pkg, false); err != nil {
			return fmt.Errorf("library %s package: %w", l.ID, err)
		}
		if l.pkg.Schema != "" && l.pkg.Schema != PackageSchema {
			return fmt.Errorf("library %s package: schema_version %q, want %q", l.ID, l.pkg.Schema, PackageSchema)
		}
		if l.pkg.Coordinates == "" || l.pkg.Repository == "" || l.pkg.Commit == "" || len(l.pkg.CVEs) == 0 {
			return fmt.Errorf("library %s package: coordinates, repository, commit and cves are required", l.ID)
		}
		inPkg := map[string]bool{}
		for _, c := range l.pkg.CVEs {
			if !cveIDPattern.MatchString(c.ID) || inPkg[c.ID] {
				return fmt.Errorf("library %s package: CVE id %q invalid or repeated", l.ID, c.ID)
			}
			inPkg[c.ID] = true
			if c.Advisory == "" {
				return fmt.Errorf("library %s %s: advisory file is required", l.ID, c.ID)
			}
			o, ok := l.CVEs[c.ID]
			if !ok {
				return fmt.Errorf("library %s: package CVE %s has no organiser entry in the series", l.ID, c.ID)
			}
			if o.Skip {
				continue
			}
			if _, err := recon.SelectProperty(o.Property); err != nil || o.Property == "" {
				return fmt.Errorf("library %s %s: property %q is not a catalogue property id", l.ID, c.ID, o.Property)
			}
			if o.FixPatch == "" {
				return fmt.Errorf("library %s %s: fix_patch is required", l.ID, c.ID)
			}
		}
		for id := range l.CVEs {
			if !inPkg[id] {
				return fmt.Errorf("library %s: organiser entry %s is not in the package", l.ID, id)
			}
		}
	}
	return nil
}

// Defaults of a series.
const (
	DefaultLibraryBudgetUSD = "20.00"
	DefaultScanWaveUnits    = 16
)

// Budget returns the library's paid-work cap.
func (s *Series) Budget(l *Library) state.Money {
	v := s.LibraryBudgetUSD
	if l.BudgetUSD != "" {
		v = l.BudgetUSD
	}
	m, _ := state.ParseMoney(v)
	return m
}

// HuntModelOf returns the Hunt model config for the library.
func (s *Series) HuntModelOf(l *Library) string {
	if l.HuntModel != "" {
		return s.Path(l.HuntModel)
	}
	return s.Path(s.HuntModel)
}

// HuntModelOverridden reports whether the library overrides the series' default
// Hunt model config path.
func (s *Series) HuntModelOverridden(l *Library) bool {
	return l.HuntModel != "" && s.Path(l.HuntModel) != s.Path(s.HuntModel)
}

// DefaultHuntModelLabel returns a human-readable identifier for the series'
// default Hunt model (model/provider from the JSON config when readable, else
// the config filename).
func (s *Series) DefaultHuntModelLabel() string {
	return huntModelLabel(s.Path(s.HuntModel))
}

// HuntModelLabelOf returns a human-readable identifier for the library's
// effective Hunt model.
func (s *Series) HuntModelLabelOf(l *Library) string {
	return huntModelLabel(s.HuntModelOf(l))
}

func huntModelLabel(path string) string {
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		var cfg struct {
			Model    string `json:"model"`
			Provider string `json:"provider"`
		}
		if json.Unmarshal(raw, &cfg) == nil && cfg.Model != "" {
			if cfg.Provider != "" {
				return cfg.Model + " (" + cfg.Provider + ")"
			}
			return cfg.Model
		}
	}
	return filepath.Base(path)
}

// guidedMaxUnits is the guided Hunt wave size (DefaultGuidedMaxUnits when a
// series built in code leaves it unset).
func (s *Series) guidedMaxUnits() int {
	if s.GuidedMaxUnits < 1 {
		return DefaultGuidedMaxUnits
	}
	return s.GuidedMaxUnits
}

func validReconCallees(v string) bool {
	return v == ReconCalleesOff || v == ReconCalleesGuided || v == ReconCalleesAll
}

// ReconCalleesOf returns the effective recon_callees mode for a library.
func (s *Series) ReconCalleesOf(l *Library) string {
	if l != nil && l.ReconCallees != "" {
		return l.ReconCallees
	}
	if s.ReconCallees != "" {
		return s.ReconCallees
	}
	return ReconCalleesOff
}

// UseReconCallees reports whether `recon -callees` should be passed for this
// library and property.
func (s *Series) UseReconCallees(l *Library, property string) bool {
	switch s.ReconCalleesOf(l) {
	case ReconCalleesAll:
		return true
	case ReconCalleesGuided:
		for _, c := range l.pkg.CVEs {
			o := l.CVEs[c.ID]
			if !o.Skip && o.Property == property {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// LibraryHoldOuts returns, for a property, every CVE of the library (not
// skipped) that is a catalogue exemplar of it. One Recon per property serves
// both the CVE-guided Hunts and the full scan, so it ablates all of them: no
// Hunt of this library is ever shown one of its own CVEs.
func LibraryHoldOuts(l *Library, property string) []string {
	var out []string
	for _, c := range l.pkg.CVEs {
		if l.CVEs[c.ID].Skip {
			continue
		}
		out = append(out, HoldOuts(property, c.ID)...)
	}
	sort.Strings(out)
	return out
}

// ScanOrder returns the properties of the library's full scan: the listed
// ones, or every catalogue property with the CVEs' properties first.
func ScanOrder(l *Library) []string {
	if len(l.ScanProperties) > 0 {
		return append([]string(nil), l.ScanProperties...)
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range l.pkg.CVEs {
		o := l.CVEs[c.ID]
		if !o.Skip && !seen[o.Property] {
			seen[o.Property] = true
			out = append(out, o.Property)
		}
	}
	all, _ := recon.AllProperties()
	for _, p := range all {
		if !seen[p.ID] {
			seen[p.ID] = true
			out = append(out, p.ID)
		}
	}
	return out
}

var cveIDPattern = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$`)

// PackageOf returns the library's loaded package.
func (l *Library) PackageOf() Package { return l.pkg }

// packagePath resolves a path inside the package (relative to the package file).
func (s *Series) packagePath(l *Library, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(filepath.Dir(s.Path(l.Package)), p)
}

// HoldOuts returns the catalogue exemplar CVE ids of the property that equal
// the CVE under test: Hunt must not be shown the answer, so Recon for that
// CVE ablates it (recon -hold-out-exemplar). Empty when the CVE is not an
// exemplar.
func HoldOuts(property, cve string) []string {
	p, err := recon.SelectProperty(property)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range p.Exemplars {
		if e.CVE == cve {
			out = append(out, e.CVE)
		}
	}
	sort.Strings(out)
	return out
}

// writeJSON writes v as indented JSON.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// ScanPlanLimits are the full scan's Recon scan-plan limits: at most Entries
// units with a static path to the property's effect calls, PerSink per
// effect-calling method, plus Exploration units without such a path. Off
// keeps the Recon context's units (the pre-plan scan).
type ScanPlanLimits struct {
	Off         bool `json:"off,omitempty"`
	Entries     int  `json:"entries,omitempty"`
	PerSink     int  `json:"per_sink,omitempty"`
	Exploration int  `json:"exploration,omitempty"`
}

// DefaultScanPlan: two entries per effect sink is one variant beside the
// best-ranked path; four exploration units per property keep a foothold in
// properties whose effect calls the graph never reaches.
var DefaultScanPlan = ScanPlanLimits{Entries: 128, PerSink: 2, Exploration: 4}
