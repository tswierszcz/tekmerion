package corpus

import "sort"

// PropertyMetrics is precision/recall/F1 for one property against a flagged
// set, plus the raw counts behind them. Only entries labelled true_positive or
// false_positive count; unknown entries are excluded. "Flagged" ids outside the
// labelled universe are ignored, so the numbers describe the fixed label set.
type PropertyMetrics struct {
	Property     string  `json:"property"`
	Positives    int     `json:"positives"`  // labelled true positives
	Negatives    int     `json:"negatives"`  // labelled false positives
	FlaggedTP    int     `json:"flagged_tp"` // flagged ids that are true positives
	FlaggedFP    int     `json:"flagged_fp"` // flagged ids that are false positives
	Precision    float64 `json:"precision"`  // FlaggedTP / (FlaggedTP+FlaggedFP)
	Recall       float64 `json:"recall"`     // FlaggedTP / Positives
	F1           float64 `json:"f1"`
	HasPrecision bool    `json:"has_precision"` // false when nothing was flagged in the universe
	HasRecall    bool    `json:"has_recall"`    // false when the property has no positives
}

// Summary is a corpus overview independent of any flagged set: label counts per
// property and the share of each false-positive category. The shares are the
// pivot-gate input — a category below 10% of all FPs is not worth chasing.
type Summary struct {
	Entries      int                       `json:"entries"`
	ByVerdict    map[string]int            `json:"by_verdict"`
	ByProperty   map[string]map[string]int `json:"by_property"`
	FPByCategory map[string]int            `json:"fp_by_category"`
	FPShare      map[string]float64        `json:"fp_share"`
}

// Summarize counts entries without needing a flagged set.
func Summarize(entries []Entry) Summary {
	s := Summary{
		ByVerdict:    map[string]int{},
		ByProperty:   map[string]map[string]int{},
		FPByCategory: map[string]int{},
		FPShare:      map[string]float64{},
	}
	totalFP := 0
	for _, e := range entries {
		s.Entries++
		s.ByVerdict[e.Verdict]++
		if s.ByProperty[e.Property] == nil {
			s.ByProperty[e.Property] = map[string]int{}
		}
		s.ByProperty[e.Property][e.Verdict]++
		if e.Verdict == FalsePositive {
			s.FPByCategory[e.FPCategory]++
			totalFP++
		}
	}
	for cat, n := range s.FPByCategory {
		s.FPShare[cat] = float64(n) / float64(totalFP)
	}
	return s
}

// Measure computes per-property precision/recall/F1 for the flagged ids (the
// units the tool reported). It is deterministic: properties are returned sorted
// by id. flagged is treated as a set; ids not present in the corpus are ignored.
func Measure(entries []Entry, flagged []string) []PropertyMetrics {
	flag := map[string]bool{}
	for _, id := range flagged {
		flag[id] = true
	}
	type acc struct{ pos, neg, ftp, ffp int }
	byProp := map[string]*acc{}
	for _, e := range entries {
		a := byProp[e.Property]
		if a == nil {
			a = &acc{}
			byProp[e.Property] = a
		}
		switch e.Verdict {
		case TruePositive:
			a.pos++
			if flag[e.ID] {
				a.ftp++
			}
		case FalsePositive:
			a.neg++
			if flag[e.ID] {
				a.ffp++
			}
		}
	}
	props := make([]string, 0, len(byProp))
	for p := range byProp {
		props = append(props, p)
	}
	sort.Strings(props)
	out := make([]PropertyMetrics, 0, len(props))
	for _, p := range props {
		a := byProp[p]
		m := PropertyMetrics{Property: p, Positives: a.pos, Negatives: a.neg, FlaggedTP: a.ftp, FlaggedFP: a.ffp}
		if a.ftp+a.ffp > 0 {
			m.Precision = float64(a.ftp) / float64(a.ftp+a.ffp)
			m.HasPrecision = true
		}
		if a.pos > 0 {
			m.Recall = float64(a.ftp) / float64(a.pos)
			m.HasRecall = true
		}
		if m.HasPrecision && m.HasRecall && m.Precision+m.Recall > 0 {
			m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
		}
		out = append(out, m)
	}
	return out
}
