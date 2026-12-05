package gateway

import (
	"fmt"
	"strings"

	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/llm/scorecard"
)

// DefaultShadowRate is the default fraction of trusted cheap-route calls that
// still execute on the flagship route to detect drift (OW-10 / R11).
const DefaultShadowRate = 0.05

// RoutePolicy configures optional OW-10 scorecard-driven routing for a paid
// model task. The flagship route is always task.Request.{Model,Provider}. A
// cheaper route is used only when the supplied Scorecard certifies CheapModel
// for Class under the active Wilson-bound Policy; ShadowRate of trusted calls
// still run on the flagship to catch drift.
type RoutePolicy struct {
	Class                 string   `json:"class"`
	CheapModel            string   `json:"cheap_model"`
	CheapProvider         string   `json:"cheap_provider"`
	CheapExpectedModel    string   `json:"cheap_expected_model,omitempty"`
	CheapExpectedProvider string   `json:"cheap_expected_provider,omitempty"`
	ShadowRate            *float64 `json:"shadow_rate,omitempty"`
	ShadowKey             string   `json:"shadow_key,omitempty"`
}

// Validate checks a RoutePolicy's required fields and bounds.
func (r RoutePolicy) Validate() error {
	if strings.TrimSpace(r.Class) == "" || strings.TrimSpace(r.CheapModel) == "" || strings.TrimSpace(r.CheapProvider) == "" {
		return fmt.Errorf("route policy requires class, cheap_model and cheap_provider")
	}
	if r.ShadowRate != nil && (*r.ShadowRate < 0 || *r.ShadowRate > 1) {
		return fmt.Errorf("route policy shadow_rate must be in [0, 1]")
	}
	return nil
}

func (r RoutePolicy) effectiveShadowRate() float64 {
	if r.ShadowRate == nil {
		return DefaultShadowRate
	}
	return *r.ShadowRate
}

// RoutingRecord captures the exact scorecard routing decision recorded inside
// gateway.Execution evidence.
type RoutingRecord struct {
	Class            string `json:"class"`
	FlagshipModel    string `json:"flagship_model"`
	FlagshipProvider string `json:"flagship_provider"`
	CheapModel       string `json:"cheap_model"`
	CheapProvider    string `json:"cheap_provider"`
	SelectedModel    string `json:"selected_model"`
	SelectedProvider string `json:"selected_provider"`
	CheapTrusted     bool   `json:"cheap_trusted"`
	Shadow           bool   `json:"shadow"`
}

func resolveRoute(taskID string, base llm.Request, rp *RoutePolicy, sc *scorecard.Scorecard, policy scorecard.Policy) (llm.Request, *RoutingRecord) {
	if rp == nil || sc == nil {
		return base, nil
	}
	key := rp.ShadowKey
	if key == "" {
		key = rp.CheapModel + "|" + rp.Class + "|" + taskID
	}
	trusted := sc.Trusted(rp.CheapModel, rp.Class, policy)
	choice := sc.Choose(rp.Class, base.Model, rp.CheapModel, policy, rp.effectiveShadowRate(), key)
	eff := base
	if choice.Model == rp.CheapModel {
		eff.Model = rp.CheapModel
		eff.Provider = rp.CheapProvider
		eff.ExpectedModel = rp.CheapExpectedModel
		eff.ExpectedProvider = rp.CheapExpectedProvider
	}
	rec := &RoutingRecord{
		Class:            rp.Class,
		FlagshipModel:    base.Model,
		FlagshipProvider: base.Provider,
		CheapModel:       rp.CheapModel,
		CheapProvider:    rp.CheapProvider,
		SelectedModel:    eff.Model,
		SelectedProvider: eff.Provider,
		CheapTrusted:     trusted,
		Shadow:           choice.Shadow,
	}
	return eff, rec
}
