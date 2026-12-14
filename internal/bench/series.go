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
	HuntModel string                  `json:"hunt_model,omitempty"`
	CVEs      map[string]OrganiserCVE `json:"cves"`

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
