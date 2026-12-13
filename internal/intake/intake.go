// Package intake implements versioned CVE and supplied-JAR intake
// (tekmerion-intake-1, tekmerion-cve-package-1) supporting discovery,
// confirm_cve, and confirm_and_find_variants goals with strict binary/source
// correspondence checks and stage-separated budgets. Existing
// tekmerion-project-1 manifests remain unchanged.
package intake

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/prepare"
	"github.com/tswierszcz/tekmerion/internal/recon"
	"github.com/tswierszcz/tekmerion/internal/state"
)

const (
	SpecSchema       = "tekmerion-intake-1"
	CVEPackageSchema = "tekmerion-cve-package-1"
	PreparedSchema   = "tekmerion-intake-prepared-1"
)

const (
	GoalDiscovery              = "discovery"
	GoalConfirmCVE             = "confirm_cve"
	GoalConfirmAndFindVariants = "confirm_and_find_variants"
)

const (
	CorrespondenceBuildVerified = "build_verified"
	// CorrespondenceStructureMatched: bytecode differs (another compiler or
	// build), but every non-synthetic class has the same members and refers
	// to the same members and string constants after normalizing javac
	// idioms. Weaker than build_verified: an instruction-level change that
	// adds or removes no member, reference or string constant is not excluded.
	CorrespondenceStructureMatched = "structure_matched"
	CorrespondenceDeclared         = "declared"
	CorrespondenceUnavailable      = "unavailable"
	CorrespondenceConflicting      = "conflicting"
)

const maxLocalArtifactBytes = 256 << 10

// maxClassBytes bounds one class file read from a supplied JAR.
const maxClassBytes = 16 << 20

var (
	cvePattern    = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// Spec is a versioned research intake manifest supporting supplied JVM
// binaries, pinned source repositories, optional CVE evidence packages, and
// stage-separated budgets.
type Spec struct {
	Schema   string       `json:"schema_version"`
	Goal     string       `json:"goal"`
	Property string       `json:"property,omitempty"`
	Target   TargetInput  `json:"target"`
	CVE      *CVEInput    `json:"cve,omitempty"`
	Budgets  StageBudgets `json:"budgets"`
}

// TargetInput declares the supplied binary and/or pinned source.
type TargetInput struct {
	Binary         string       `json:"binary,omitempty"`
	ExpectedSHA256 string       `json:"expected_sha256,omitempty"`
	Coordinates    string       `json:"coordinates,omitempty"`
	Classpath      []string     `json:"classpath,omitempty"`
	Source         *SourceInput `json:"source,omitempty"`
}

// SourceInput declares the pinned source repository and optional TM1 prepared
// work directory used to check binary-to-source correspondence.
type SourceInput struct {
	Repository   string `json:"repository"`
	Revision     string `json:"revision"`
	PreparedWork string `json:"prepared_work,omitempty"`
}

// CVEInput declares a known vulnerability to confirm and/or hunt variants of.
// Only ID is required in an identifier-only investigation.
type CVEInput struct {
	ID               string           `json:"id"`
	References       []ReferenceInput `json:"references,omitempty"`
	AffectedVersions []string         `json:"affected_versions,omitempty"`
	FixCommit        string           `json:"fix_commit,omitempty"`
	PatchFile        string           `json:"patch_file,omitempty"`
	Reproducer       string           `json:"reproducer,omitempty"`
	Notes            string           `json:"notes,omitempty"`
}

// ReferenceInput names an advisory URL and/or an offline cached local document.
type ReferenceInput struct {
	URL         string `json:"url,omitempty"`
	File        string `json:"file,omitempty"`
	RetrievedAt string `json:"retrieved_at,omitempty"`
}

// StageBudgets keeps confirmation, variant hunting, and broader discovery
// allocations explicitly separate so confirmation failure never silently
// spends variant or discovery funds.
type StageBudgets struct {
	Confirmation                      *state.BudgetConfig `json:"confirmation,omitempty"`
	VariantHunting                    *state.BudgetConfig `json:"variant_hunting,omitempty"`
	Discovery                         *state.BudgetConfig `json:"discovery,omitempty"`
	AllowDiscoveryOnConfirmationError bool                `json:"allow_discovery_on_confirmation_failure,omitempty"`
}

// ParseSpec decodes and validates a tekmerion-intake-1 manifest strictly.
func ParseSpec(raw []byte) (Spec, error) {
	var s Spec
	if err := jsonx.Decode(raw, &s, false); err != nil {
		return s, err
	}
	return s, s.Validate()
}

func (s Spec) Validate() error {
	if s.Schema != SpecSchema {
		return fmt.Errorf("intake schema_version %q, want %q", s.Schema, SpecSchema)
	}
	switch s.Goal {
	case GoalDiscovery, GoalConfirmCVE, GoalConfirmAndFindVariants:
	default:
		return fmt.Errorf("intake goal %q must be discovery, confirm_cve or confirm_and_find_variants", s.Goal)
	}
	if s.Property != "" {
		if _, err := recon.SelectProperty(s.Property); err != nil {
			return fmt.Errorf("intake property: %w", err)
		}
	}
	if s.Target.Binary == "" && s.Target.Source == nil {
		return fmt.Errorf("intake target requires at least one of binary or source")
	}
	if s.Target.Source != nil {
		if strings.TrimSpace(s.Target.Source.Repository) == "" {
			return fmt.Errorf("intake target.source.repository is required")
		}
		if !commitPattern.MatchString(s.Target.Source.Revision) {
			return fmt.Errorf("intake target.source.revision %q must be a full commit id", s.Target.Source.Revision)
		}
	}
	if s.Goal == GoalConfirmCVE || s.Goal == GoalConfirmAndFindVariants {
		if s.CVE == nil {
			return fmt.Errorf("intake goal %s requires a cve package (at least cve.id)", s.Goal)
		}
	}
	if s.CVE != nil {
		if !cvePattern.MatchString(s.CVE.ID) {
			return fmt.Errorf("intake cve.id %q must be a CVE-YYYY-NNNN+ or GHSA-xxxx-xxxx-xxxx identifier", s.CVE.ID)
		}
		if s.CVE.FixCommit != "" && !commitPattern.MatchString(s.CVE.FixCommit) {
			return fmt.Errorf("intake cve.fix_commit %q must be a full commit id", s.CVE.FixCommit)
		}
		if len(s.CVE.Notes) > 8000 || !utf8.ValidString(s.CVE.Notes) {
			return fmt.Errorf("intake cve.notes must be valid UTF-8 of at most 8000 bytes")
		}
		for i, r := range s.CVE.References {
			if strings.TrimSpace(r.URL) == "" && strings.TrimSpace(r.File) == "" {
				return fmt.Errorf("intake cve.references[%d] needs url or file", i)
			}
			if r.RetrievedAt != "" {
				if _, err := time.Parse(time.RFC3339, r.RetrievedAt); err != nil {
					return fmt.Errorf("intake cve.references[%d].retrieved_at: %w", i, err)
				}
			}
		}
	}
	for name, b := range map[string]*state.BudgetConfig{
		"confirmation":    s.Budgets.Confirmation,
		"variant_hunting": s.Budgets.VariantHunting,
		"discovery":       s.Budgets.Discovery,
	} {
		if b != nil {
			if err := b.Validate(); err != nil {
				return fmt.Errorf("intake budgets.%s: %w", name, err)
			}
		}
	}
	switch s.Goal {
	case GoalDiscovery:
		if s.Budgets.Discovery == nil {
			return fmt.Errorf("intake goal discovery requires budgets.discovery")
		}
	case GoalConfirmCVE:
		if s.Budgets.Confirmation == nil {
			return fmt.Errorf("intake goal confirm_cve requires budgets.confirmation")
		}
	case GoalConfirmAndFindVariants:
		if s.Budgets.Confirmation == nil || s.Budgets.VariantHunting == nil {
			return fmt.Errorf("intake goal confirm_and_find_variants requires separate budgets.confirmation and budgets.variant_hunting")
		}
	}
	return nil
}

// BinaryRecord captures the authoritative identity of a supplied JVM binary.
type BinaryRecord struct {
	Path            string            `json:"path"`
	SHA256          string            `json:"sha256"`
	Size            int64             `json:"size"`
	Coordinates     string            `json:"coordinates,omitempty"`
	ManifestVersion string            `json:"manifest_version,omitempty"`
	ClassCount      int               `json:"class_count"`
	ClassHashes     map[string]string `json:"class_hashes,omitempty"`
	// classBytes keeps the class files for structural comparison; it is not
	// part of the recorded identity.
	classBytes map[string][]byte
}

// Correspondence records the verified relationship between a supplied binary
// and source. A version string or repository URL alone never proves
// correspondence. MatchedClasses counts classes matched at the level Status
// names: identical bytecode for build_verified, normalized structure
// otherwise. BytecodeDiffClasses counts classes whose bytes differ from the
// prepared build.
type Correspondence struct {
	Status              string   `json:"status"` // build_verified | structure_matched | declared | unavailable | conflicting
	AuthoritativeScope  string   `json:"authoritative_scope"`
	PreparedAppSHA256   string   `json:"prepared_app_sha256,omitempty"`
	MatchedClasses      int      `json:"matched_classes"`
	BytecodeDiffClasses int      `json:"bytecode_diff_classes,omitempty"`
	ConflictingClasses  []string `json:"conflicting_classes,omitempty"`
	Reason              string   `json:"reason"`
}

// ReferenceSnapshot is one snapshotted or unverified advisory reference.
type ReferenceSnapshot struct {
	URL         string `json:"url,omitempty"`
	File        string `json:"file,omitempty"`
	RetrievedAt string `json:"retrieved_at,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Available   bool   `json:"available"`
	Origin      string `json:"origin"`
	Gap         string `json:"gap,omitempty"`
	// SavedAs is the file name Save stores a local reference's bytes under
	// (advisory/<name>), so a later stage (Hunt's advisory-guided selection)
	// reads exactly the text this package hashed.
	SavedAs string `json:"saved_as,omitempty"`
	text    []byte
}

// CVEPackage is a reusable, versioned, content-addressed evidence package
// prepared from a CVE input. Advisory statements remain claims to verify.
type CVEPackage struct {
	Schema           string              `json:"schema_version"`
	PackageSHA256    string              `json:"package_sha256"`
	ID               string              `json:"id"`
	Origin           string              `json:"origin"`
	PreparedAt       string              `json:"prepared_at"`
	References       []ReferenceSnapshot `json:"references"`
	AffectedVersions []string            `json:"affected_versions,omitempty"`
	VersionConflicts []string            `json:"version_conflicts,omitempty"`
	FixCommit        string              `json:"fix_commit,omitempty"`
	PatchSHA256      string              `json:"patch_sha256,omitempty"`
	// patch keeps the supplied patch bytes so Save can store them beside the
	// package; PatchSHA256 binds them.
	patch            []byte
	ReproducerSHA256 string `json:"reproducer_sha256,omitempty"`
	// ReproducerName is the supplied reproducer's file name; Save stores the
	// bytes as reproducer/<name> so a later stage can run it as a harness.
	ReproducerName string `json:"reproducer_name,omitempty"`
	reproducer     []byte
	Notes          string   `json:"notes,omitempty"`
	Gaps           []string `json:"gaps"`
}

// Prepared is the normalized output of intake preparation, ready to anchor
// confirmation, variant hunting, and discovery runs under separate budgets.
type Prepared struct {
	Schema     string        `json:"schema_version"`
	SpecSHA256 string        `json:"spec_sha256"`
	Goal       string        `json:"goal"`
	Property   string        `json:"property,omitempty"`
	Binary     *BinaryRecord `json:"binary,omitempty"`
	Source     *SourceInput  `json:"source,omitempty"`
	// PreparedManifestSHA256 identifies the verified TM1 build named by
	// source.prepared_work; Recon/Hunt states record the same hash, so a
	// stage can check it runs on the build intake inspected.
	PreparedManifestSHA256 string         `json:"prepared_manifest_sha256,omitempty"`
	Correspondence         Correspondence `json:"correspondence"`
	CVEPackage             *CVEPackage    `json:"cve_package,omitempty"`
	Budgets                StageBudgets   `json:"budgets"`
	Gaps                   []string       `json:"gaps"`
}

// Prepare loads an intake manifest file, inspects any supplied binary JAR,
// verifies binary-to-source correspondence when a prepared build is supplied,
// and builds a deterministic, content-addressed CVE evidence package.
func Prepare(specPath string, now time.Time) (*Prepared, error) {
	raw, err := os.ReadFile(specPath)
	if err != nil {
		return nil, err
	}
	spec, err := ParseSpec(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", specPath, err)
	}
	baseDir := filepath.Dir(specPath)
	return PrepareSpec(spec, raw, baseDir, now)
}

// PrepareSpec runs intake preparation for an already-decoded Spec with
// relative paths resolved against baseDir.
func PrepareSpec(spec Spec, specRaw []byte, baseDir string, now time.Time) (*Prepared, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	p := &Prepared{
		Schema:     PreparedSchema,
		SpecSHA256: sha256Prefixed(specRaw),
		Goal:       spec.Goal,
		Property:   spec.Property,
		Source:     spec.Target.Source,
		Budgets:    spec.Budgets,
		Gaps:       []string{},
	}

	resolvePath := func(rel string) string {
		if rel == "" || filepath.IsAbs(rel) {
			return rel
		}
		return filepath.Join(baseDir, rel)
	}

	if spec.Target.Binary != "" {
		binPath := resolvePath(spec.Target.Binary)
		rec, err := inspectJAR(binPath, spec.Target.Coordinates)
		if err != nil {
			return nil, fmt.Errorf("supplied binary %s: %w", spec.Target.Binary, err)
		}
		p.Binary = rec
		if spec.Target.ExpectedSHA256 != "" {
			want := normalizeSHA(spec.Target.ExpectedSHA256)
			if rec.SHA256 != want {
				return nil, fmt.Errorf("supplied binary SHA-256 %s does not match expected_sha256 %s", rec.SHA256, want)
			}
		}
	}

	if src := spec.Target.Source; src != nil && src.PreparedWork != "" {
		v, err := prepare.Verify(resolvePath(src.PreparedWork))
		if err != nil {
			return nil, fmt.Errorf("prepared_work %s: %w", src.PreparedWork, err)
		}
		p.PreparedManifestSHA256 = sha256Prefixed(v.RawManifest)
	}

	corr, corrGaps, err := evaluateCorrespondence(p.Binary, spec.Target.Source, resolvePath)
	if err != nil {
		return nil, err
	}
	p.Correspondence = corr
	p.Gaps = append(p.Gaps, corrGaps...)

	if spec.CVE != nil {
		pkg, err := buildCVEPackage(spec.CVE, p.Binary, spec.Target.Coordinates, resolvePath, now)
		if err != nil {
			return nil, err
		}
		p.CVEPackage = pkg
		p.Gaps = append(p.Gaps, pkg.Gaps...)
	}

	return p, nil
}

// AllowedStageBudget returns the immutable stage budget for a requested phase
// ("confirmation", "variant_hunting", or "discovery"), enforcing that
// confirmation failure never silently spends the discovery allocation unless
// explicitly allowed by the intake manifest.
func AllowedStageBudget(p *Prepared, stage string, confirmationSucceeded bool) (*state.BudgetConfig, error) {
	if p == nil {
		return nil, fmt.Errorf("nil prepared intake")
	}
	switch stage {
	case "confirmation":
		if p.Budgets.Confirmation == nil {
			return nil, fmt.Errorf("intake goal %s has no confirmation budget", p.Goal)
		}
		return p.Budgets.Confirmation, nil
	case "variant_hunting":
		if p.Budgets.VariantHunting == nil {
			return nil, fmt.Errorf("intake goal %s has no variant_hunting budget", p.Goal)
		}
		return p.Budgets.VariantHunting, nil
	case "discovery":
		if p.Budgets.Discovery == nil {
			return nil, fmt.Errorf("intake goal %s has no discovery budget", p.Goal)
		}
		if p.Goal != GoalDiscovery && !confirmationSucceeded && !p.Budgets.AllowDiscoveryOnConfirmationError {
			return nil, fmt.Errorf("discovery budget is blocked after confirmation failure (set allow_discovery_on_confirmation_failure explicitly to override)")
		}
		return p.Budgets.Discovery, nil
	default:
		return nil, fmt.Errorf("unknown intake budget stage %q", stage)
	}
}

// Save writes intake-prepared.json (and cve-package.json when present) into
// outDir, creating the directory if needed.
func Save(outDir string, p *Prepared) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if p.CVEPackage != nil {
		b, err := json.MarshalIndent(p.CVEPackage, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(outDir, "cve-package.json"), append(b, '\n'), 0o644); err != nil {
			return err
		}
		if p.CVEPackage.patch != nil {
			if err := os.WriteFile(filepath.Join(outDir, PatchFileName), p.CVEPackage.patch, 0o644); err != nil {
				return err
			}
		}
		for _, r := range p.CVEPackage.References {
			if r.SavedAs == "" || r.text == nil {
				continue
			}
			if err := os.MkdirAll(filepath.Join(outDir, AdvisoryDir), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(outDir, AdvisoryDir, r.SavedAs), r.text, 0o644); err != nil {
				return err
			}
		}
		if p.CVEPackage.reproducer != nil {
			if err := os.MkdirAll(filepath.Join(outDir, ReproducerDir), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(outDir, ReproducerDir, p.CVEPackage.ReproducerName), p.CVEPackage.reproducer, 0o644); err != nil {
				return err
			}
		}
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "intake-prepared.json"), append(b, '\n'), 0o644)
}

// PatchFileName is the copy of the supplied patch Save writes beside the package.
const PatchFileName = "fix.patch"

// AdvisoryDir is the directory under a saved intake that holds the bytes of
// each local advisory reference, under its reference's saved_as name.
const AdvisoryDir = "advisory"

// Advisory is one saved advisory reference's text, checked against the hash
// the CVE package recorded. It is an advisory claim, never evidence.
type Advisory struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Text   []byte `json:"-"`
}

// LoadAdvisories reads the saved local advisory references of a loaded intake,
// each checked against its recorded sha256. A reference without saved bytes
// (a remote URL, or an intake saved before advisories were stored) is skipped;
// the package's gaps already record it.
func LoadAdvisories(dir string, p *Prepared) ([]Advisory, error) {
	if p == nil || p.CVEPackage == nil {
		return nil, nil
	}
	var out []Advisory
	for _, r := range p.CVEPackage.References {
		if !r.Available || r.SavedAs == "" {
			continue
		}
		if r.SavedAs != filepath.Base(r.SavedAs) || r.SavedAs == "." || r.SavedAs == ".." {
			return nil, fmt.Errorf("intake advisory saved_as %q is not a plain file name", r.SavedAs)
		}
		b, err := readBounded(filepath.Join(dir, AdvisoryDir, r.SavedAs), maxLocalArtifactBytes)
		if err != nil {
			return nil, err
		}
		if sha256Prefixed(b) != r.SHA256 {
			return nil, fmt.Errorf("%s/%s does not match the reference sha256", AdvisoryDir, r.SavedAs)
		}
		out = append(out, Advisory{Name: r.SavedAs, SHA256: r.SHA256, Text: b})
	}
	return out, nil
}

// ReproducerDir is the directory under a saved intake that holds the supplied
// reproducer, under its own file name.
const ReproducerDir = "reproducer"

// LoadReproducer reads the supplied reproducer of a loaded intake from its
// saved directory, checked against the package's reproducer_sha256. An intake
// saved before reproducers were stored has a hash but no name: re-run intake.
func LoadReproducer(dir string, p *Prepared) (name string, src []byte, err error) {
	if p == nil || p.CVEPackage == nil || p.CVEPackage.ReproducerSHA256 == "" {
		return "", nil, fmt.Errorf("intake has no supplied reproducer (cve.reproducer)")
	}
	name = p.CVEPackage.ReproducerName
	if name == "" {
		return "", nil, fmt.Errorf("intake records a reproducer hash but not its file; re-run tekmerion intake to store it")
	}
	if name != filepath.Base(name) || name == "." || name == ".." {
		return "", nil, fmt.Errorf("intake reproducer_name %q is not a plain file name", name)
	}
	if src, err = readBounded(filepath.Join(dir, ReproducerDir, name), maxLocalArtifactBytes); err != nil {
		return "", nil, err
	}
	if sha256Prefixed(src) != p.CVEPackage.ReproducerSHA256 {
		return "", nil, fmt.Errorf("%s/%s does not match the package reproducer_sha256", ReproducerDir, name)
	}
	return name, src, nil
}

// Load reads a saved intake (intake-prepared.json and, when the package names
// a patch, fix.patch checked against its recorded hash) for a later stage.
func Load(dir string) (*Prepared, []byte, error) {
	raw, err := readBounded(filepath.Join(dir, "intake-prepared.json"), 64<<20)
	if err != nil {
		return nil, nil, err
	}
	var p Prepared
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, nil, fmt.Errorf("intake-prepared.json: %w", err)
	}
	if p.Schema != PreparedSchema {
		return nil, nil, fmt.Errorf("intake-prepared.json schema_version %q, want %q", p.Schema, PreparedSchema)
	}
	for name, b := range map[string]*state.BudgetConfig{"confirmation": p.Budgets.Confirmation, "variant_hunting": p.Budgets.VariantHunting, "discovery": p.Budgets.Discovery} {
		if b != nil {
			if err := b.Validate(); err != nil {
				return nil, nil, fmt.Errorf("intake budgets.%s: %w", name, err)
			}
		}
	}
	var patch []byte
	if p.CVEPackage != nil && p.CVEPackage.PatchSHA256 != "" {
		if patch, err = readBounded(filepath.Join(dir, PatchFileName), maxLocalArtifactBytes); err != nil {
			return nil, nil, err
		}
		if sha256Prefixed(patch) != p.CVEPackage.PatchSHA256 {
			return nil, nil, fmt.Errorf("%s does not match the package patch_sha256", PatchFileName)
		}
	}
	return &p, patch, nil
}

func inspectJAR(path, coordinates string) (*BinaryRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("open jar: %w", err)
	}
	defer zr.Close()

	classes := map[string]string{}
	classBytes := map[string][]byte{}
	manifestVersion := ""
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, ".class") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			b, cerr := io.ReadAll(io.LimitReader(rc, maxClassBytes+1))
			_ = rc.Close()
			if cerr != nil {
				return nil, cerr
			}
			if len(b) > maxClassBytes {
				return nil, fmt.Errorf("class %s exceeds %d bytes", f.Name, maxClassBytes)
			}
			h := sha256.Sum256(b)
			classes[f.Name] = "sha256:" + hex.EncodeToString(h[:])
			classBytes[f.Name] = b
		} else if f.Name == "META-INF/MANIFEST.MF" {
			rc, err := f.Open()
			if err == nil {
				manifestVersion = parseManifestVersion(rc)
				_ = rc.Close()
			}
		}
	}
	return &BinaryRecord{
		Path:            filepath.ToSlash(path),
		SHA256:          sha256Prefixed(raw),
		Size:            int64(len(raw)),
		Coordinates:     coordinates,
		ManifestVersion: manifestVersion,
		ClassCount:      len(classes),
		ClassHashes:     classes,
		classBytes:      classBytes,
	}, nil
}

func parseManifestVersion(r io.Reader) string {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		for _, prefix := range []string{"Implementation-Version:", "Bundle-Version:", "Specification-Version:"} {
			if strings.HasPrefix(line, prefix) {
				v := strings.TrimSpace(strings.TrimPrefix(line, prefix))
				if v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func evaluateCorrespondence(bin *BinaryRecord, src *SourceInput, resolve func(string) string) (Correspondence, []string, error) {
	if bin == nil && src != nil {
		if src.PreparedWork != "" {
			if _, err := prepare.Verify(resolve(src.PreparedWork)); err != nil {
				return Correspondence{}, nil, fmt.Errorf("prepared_work %s: %w", src.PreparedWork, err)
			}
			return Correspondence{
				Status:             CorrespondenceBuildVerified,
				AuthoritativeScope: "prepared_build",
				Reason:             "source-only intake backed by a verified TM1 prepared build",
			}, nil, nil
		}
		return Correspondence{
			Status:             CorrespondenceDeclared,
			AuthoritativeScope: "source_only",
			Reason:             "source revision declared without a supplied binary or verified TM1 build",
		}, []string{"no supplied binary or TM1 build verified; findings require build and runtime verification"}, nil
	}

	// Supplied binary is always authoritative for binary-level confirmation.
	if src == nil {
		return Correspondence{
			Status:             CorrespondenceUnavailable,
			AuthoritativeScope: "supplied_binary",
			Reason:             "binary-only intake: no source repository or revision supplied",
		}, []string{"source repository is unavailable; source-level claims are limited until matching source is supplied"}, nil
	}
	if src.PreparedWork == "" {
		return Correspondence{
			Status:             CorrespondenceDeclared,
			AuthoritativeScope: "supplied_binary",
			Reason:             "source revision is declared alongside the supplied binary without a build-verified comparison",
		}, []string{"binary-to-source correspondence is declared only; a version string or source link does not prove the supplied binary matches the source revision"}, nil
	}
	v, err := prepare.Verify(resolve(src.PreparedWork))
	if err != nil {
		return Correspondence{}, nil, fmt.Errorf("prepared_work %s: %w", src.PreparedWork, err)
	}
	appPath := filepath.Join(v.Work, "out", filepath.FromSlash(v.Run.Artifacts.App.Path))
	appRec, err := inspectJAR(appPath, "")
	if err != nil {
		return Correspondence{}, nil, fmt.Errorf("prepared app jar %s: %w", appPath, err)
	}
	if bin.SHA256 == appRec.SHA256 {
		return Correspondence{
			Status:             CorrespondenceBuildVerified,
			AuthoritativeScope: "supplied_binary",
			PreparedAppSHA256:  appRec.SHA256,
			MatchedClasses:     bin.ClassCount,
			Reason:             "supplied binary SHA-256 matches the TM1 prepared build output exactly",
		}, nil, nil
	}
	// Compare per-class bytecode hashes (JAR timestamps/order can differ across builds).
	var byteConflicts []string
	matched := 0
	for cls, h := range bin.ClassHashes {
		if ah, ok := appRec.ClassHashes[cls]; !ok {
			byteConflicts = append(byteConflicts, "only-in-supplied:"+cls)
		} else if ah != h {
			byteConflicts = append(byteConflicts, "bytecode-diff:"+cls)
		} else {
			matched++
		}
	}
	for cls := range appRec.ClassHashes {
		if _, ok := bin.ClassHashes[cls]; !ok {
			byteConflicts = append(byteConflicts, "only-in-prepared:"+cls)
		}
	}
	if len(byteConflicts) == 0 && bin.ClassCount > 0 {
		return Correspondence{
			Status:             CorrespondenceBuildVerified,
			AuthoritativeScope: "supplied_binary",
			PreparedAppSHA256:  appRec.SHA256,
			MatchedClasses:     matched,
			Reason:             "all class bytecode hashes in the supplied binary match the TM1 prepared build (container metadata differs)",
		}, nil, nil
	}

	// Bytes differ: a published JAR and a rebuild of the same commit usually
	// do. Compare normalized class structure instead.
	structMatched, conflicts := compareStructures(bin.classBytes, appRec.classBytes)
	bytecodeDiff := 0
	for _, c := range byteConflicts {
		if strings.HasPrefix(c, "bytecode-diff:") {
			bytecodeDiff++
		}
	}
	if len(conflicts) == 0 && structMatched > 0 {
		corr := Correspondence{
			Status:              CorrespondenceStructureMatched,
			AuthoritativeScope:  "supplied_binary",
			PreparedAppSHA256:   appRec.SHA256,
			MatchedClasses:      structMatched,
			BytecodeDiffClasses: bytecodeDiff,
			Reason:              fmt.Sprintf("bytecode of %d classes differs from the TM1 prepared build, but all %d non-synthetic classes match in members, referenced members and string constants after normalizing compiler idioms", bytecodeDiff, structMatched),
		}
		gap := "binary-to-source correspondence is structural only: the supplied bytecode differs from the TM1 build, so an instruction-level difference that adds or removes no member, member reference or string constant is not excluded; confirm behaviour against the supplied binary"
		return corr, []string{gap}, nil
	}
	total := len(conflicts)
	if total > 32 {
		conflicts = append(conflicts[:32], fmt.Sprintf("... (%d more)", total-32))
	}
	return Correspondence{
		Status:              CorrespondenceConflicting,
		AuthoritativeScope:  "supplied_binary",
		PreparedAppSHA256:   appRec.SHA256,
		MatchedClasses:      structMatched,
		BytecodeDiffClasses: bytecodeDiff,
		ConflictingClasses:  conflicts,
		Reason:              fmt.Sprintf("supplied binary differs structurally from the prepared build in %d class entries (%d classes match after normalization); supplied binary remains authoritative for binary-level confirmation", total, structMatched),
	}, []string{"binary-to-source correspondence is conflicting; source-only discoveries must be verified directly against the supplied binary before attribution"}, nil
}

func buildCVEPackage(in *CVEInput, bin *BinaryRecord, coords string, resolve func(string) string, now time.Time) (*CVEPackage, error) {
	pkg := &CVEPackage{
		Schema:           CVEPackageSchema,
		ID:               in.ID,
		Origin:           "advisory_claim",
		PreparedAt:       now.UTC().Format(time.RFC3339),
		References:       []ReferenceSnapshot{},
		AffectedVersions: append([]string{}, in.AffectedVersions...),
		FixCommit:        in.FixCommit,
		Notes:            in.Notes,
		Gaps:             []string{"advisory statements, affected-version claims and supplied reproducers remain unverified claims until reproduced and independently validated"},
	}

	if len(in.References) == 0 {
		pkg.Gaps = append(pkg.Gaps, "identifier-only CVE intake: no advisory references were supplied")
	}
	for _, ref := range in.References {
		snap := ReferenceSnapshot{
			URL:         ref.URL,
			File:        ref.File,
			RetrievedAt: ref.RetrievedAt,
			Origin:      "advisory_claim",
		}
		if ref.File != "" {
			b, err := readBounded(resolve(ref.File), maxLocalArtifactBytes)
			if err != nil {
				snap.Available = false
				snap.Gap = fmt.Sprintf("local reference %q unavailable: %v", ref.File, err)
				pkg.Gaps = append(pkg.Gaps, snap.Gap)
			} else {
				snap.Available = true
				snap.SHA256 = sha256Prefixed(b)
				snap.Size = int64(len(b))
				snap.SavedAs = fmt.Sprintf("%02d-%s", len(pkg.References)+1, filepath.Base(ref.File))
				snap.text = b
				if snap.RetrievedAt == "" {
					snap.RetrievedAt = now.UTC().Format(time.RFC3339)
				}
			}
		} else {
			snap.Available = false
			snap.Gap = fmt.Sprintf("remote reference %q not snapshotted locally (offline intake)", ref.URL)
			pkg.Gaps = append(pkg.Gaps, snap.Gap)
		}
		pkg.References = append(pkg.References, snap)
	}

	if in.PatchFile != "" {
		b, err := readBounded(resolve(in.PatchFile), maxLocalArtifactBytes)
		if err != nil {
			pkg.Gaps = append(pkg.Gaps, fmt.Sprintf("supplied patch_file %q unavailable: %v", in.PatchFile, err))
		} else {
			pkg.PatchSHA256 = sha256Prefixed(b)
			pkg.patch = b
		}
	}
	if in.Reproducer != "" {
		b, err := readBounded(resolve(in.Reproducer), maxLocalArtifactBytes)
		if err != nil {
			pkg.Gaps = append(pkg.Gaps, fmt.Sprintf("supplied reproducer %q unavailable: %v", in.Reproducer, err))
		} else {
			pkg.ReproducerSHA256 = sha256Prefixed(b)
			pkg.ReproducerName = filepath.Base(in.Reproducer)
			pkg.reproducer = b
		}
	}

	// Check declared/manifest target version against advisory affected_versions claims.
	targetVer := versionFromCoordinates(coords)
	if targetVer == "" && bin != nil {
		targetVer = bin.ManifestVersion
	}
	if targetVer != "" && len(in.AffectedVersions) > 0 {
		matched := false
		for _, v := range in.AffectedVersions {
			if strings.TrimSpace(v) == targetVer {
				matched = true
				break
			}
		}
		if !matched {
			conflict := fmt.Sprintf("target version %q is not listed in advisory affected_versions %v", targetVer, in.AffectedVersions)
			pkg.VersionConflicts = append(pkg.VersionConflicts, conflict)
			pkg.Gaps = append(pkg.Gaps, "conflicting version claim: "+conflict)
		}
	}

	// Deterministic content hash excludes PreparedAt so identical inputs yield
	// identical package hashes across runs.
	// A retrieved_at that intake filled in (the input gave none) is the
	// time of this run, not a property of the reference, so it stays out
	// of the hash too; one the input states is part of the claim.
	hashable := *pkg
	hashable.PackageSHA256 = ""
	hashable.PreparedAt = ""
	hashable.References = append([]ReferenceSnapshot{}, pkg.References...)
	for i := range hashable.References {
		if i < len(in.References) && in.References[i].RetrievedAt == "" {
			hashable.References[i].RetrievedAt = ""
		}
	}
	b, err := json.Marshal(hashable)
	if err != nil {
		return nil, err
	}
	pkg.PackageSHA256 = sha256Prefixed(b)
	return pkg, nil
}

func versionFromCoordinates(coords string) string {
	parts := strings.Split(strings.TrimSpace(coords), ":")
	if len(parts) >= 3 {
		return parts[2]
	}
	return ""
}

func readBounded(path string, maxBytes int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("exceeds %d byte cap", maxBytes)
	}
	return os.ReadFile(path)
}

func sha256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func normalizeSHA(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.HasPrefix(s, "sha256:") {
		return s
	}
	return "sha256:" + s
}
