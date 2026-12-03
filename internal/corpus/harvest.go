package corpus

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/jsonx"
	"github.com/tswierszcz/tekmerion/internal/recon"
)

const HarvestSchema = "tekmerion-harvest-1"

// HarvestCandidate is one candidate (pre-fix, fix-commit) pilot pair extracted
// from a local GitHub Advisory Database (OSV JSON) checkout. Output is a
// selection list only; Tekmerion never clones or builds harvested targets
// automatically.
type HarvestCandidate struct {
	GHSAID        string   `json:"ghsa_id"`
	CVE           string   `json:"cve,omitempty"`
	Package       string   `json:"package"`
	Repository    string   `json:"repository"`
	FixCommit     string   `json:"fix_commit"`
	CWEs          []string `json:"cwe"`
	Properties    []string `json:"properties"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Summary       string   `json:"summary,omitempty"`
}

// HarvestReport is the deterministic selection list returned by Harvest.
type HarvestReport struct {
	Schema     string             `json:"schema_version"`
	Scanned    int                `json:"advisories_scanned"`
	Candidates []HarvestCandidate `json:"candidates"`
}

var ghCommitRe = regexp.MustCompile(`^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$`)

type osvAdvisory struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	DatabaseSpecific struct {
		CWEIDs []string `json:"cwe_ids"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

// normalizeCWE turns "CWE-022", "CWE-22" or "22" into "22".
func normalizeCWE(raw string) string {
	s := strings.TrimSpace(strings.ToUpper(raw))
	s = strings.TrimPrefix(s, "CWE-")
	s = strings.TrimLeft(s, "0")
	return s
}

// Harvest scans OSV JSON advisory files under dir (such as a local clone of
// github/advisory-database) for Maven advisories that match at least one
// catalogued property's CWE and carry a GitHub fix-commit reference. When
// propertyFilter is non-empty, only candidates matching that property id are
// returned. limit <= 0 returns all matches.
func Harvest(dir, propertyFilter string, limit int) (HarvestReport, error) {
	props, err := recon.AllProperties()
	if err != nil {
		return HarvestReport{}, err
	}
	if propertyFilter != "" {
		found := false
		for _, p := range props {
			if p.ID == propertyFilter {
				found = true
				break
			}
		}
		if !found {
			return HarvestReport{}, fmt.Errorf("unknown property filter %q", propertyFilter)
		}
	}
	cweToProps := map[string][]string{}
	for _, p := range props {
		if propertyFilter != "" && p.ID != propertyFilter {
			continue
		}
		for _, c := range p.CWE {
			n := normalizeCWE(c)
			if n != "" && !slices.Contains(cweToProps[n], p.ID) {
				cweToProps[n] = append(cweToProps[n], p.ID)
			}
		}
	}
	report := HarvestReport{Schema: HarvestSchema, Candidates: []HarvestCandidate{}}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var adv osvAdvisory
		if err := jsonx.Decode(raw, &adv, true); err != nil {
			return nil // ignore non-OSV JSON metadata files in the tree
		}
		if adv.ID == "" {
			return nil
		}
		report.Scanned++
		var matchedCWEs, matchedProps []string
		for _, rawCWE := range adv.DatabaseSpecific.CWEIDs {
			n := normalizeCWE(rawCWE)
			if ps, ok := cweToProps[n]; ok {
				if !slices.Contains(matchedCWEs, n) {
					matchedCWEs = append(matchedCWEs, n)
				}
				for _, pid := range ps {
					if !slices.Contains(matchedProps, pid) {
						matchedProps = append(matchedProps, pid)
					}
				}
			}
		}
		if len(matchedProps) == 0 {
			return nil
		}
		repo, commit := "", ""
		for _, ref := range adv.References {
			if m := ghCommitRe.FindStringSubmatch(ref.URL); m != nil {
				repo = "https://github.com/" + m[1]
				commit = strings.ToLower(m[2])
				break
			}
		}
		if commit == "" {
			return nil
		}
		cve := ""
		for _, a := range adv.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				cve = a
				break
			}
		}
		sort.Strings(matchedCWEs)
		sort.Strings(matchedProps)
		for _, aff := range adv.Affected {
			if !strings.EqualFold(aff.Package.Ecosystem, "Maven") || aff.Package.Name == "" {
				continue
			}
			fixed := []string{}
			for _, rng := range aff.Ranges {
				for _, ev := range rng.Events {
					if ev.Fixed != "" && !slices.Contains(fixed, ev.Fixed) {
						fixed = append(fixed, ev.Fixed)
					}
				}
			}
			sort.Strings(fixed)
			report.Candidates = append(report.Candidates, HarvestCandidate{
				GHSAID:        adv.ID,
				CVE:           cve,
				Package:       aff.Package.Name,
				Repository:    repo,
				FixCommit:     commit,
				CWEs:          matchedCWEs,
				Properties:    matchedProps,
				FixedVersions: fixed,
				Summary:       adv.Summary,
			})
		}
		return nil
	})
	if err != nil {
		return HarvestReport{}, err
	}
	sort.Slice(report.Candidates, func(i, j int) bool {
		if report.Candidates[i].GHSAID != report.Candidates[j].GHSAID {
			return report.Candidates[i].GHSAID < report.Candidates[j].GHSAID
		}
		return report.Candidates[i].Package < report.Candidates[j].Package
	})
	if limit > 0 && len(report.Candidates) > limit {
		report.Candidates = report.Candidates[:limit]
	}
	return report, nil
}
