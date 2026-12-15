package hunt

import (
	"encoding/json"

	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/recon"
)

// ResponseSchema returns a provider-side JSON Schema for tekmerion-hunt-result-1
// parameterized by the investigated property's mechanism_keys and the unit
// context's input_identity, entry_id and excerpt IDs. Strict is false because
// Candidate.Harness is optional and contains polymorphic value tokens; local
// ParseOutput remains the authoritative gate.
func ResponseSchema(p recon.Property, c Context) *llm.JSONSchema {
	citation := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"excerpt", "line_start", "line_end"},
		"properties": map[string]any{
			"excerpt":    map[string]any{"type": "string"},
			"line_start": map[string]any{"type": "integer"},
			"line_end":   map[string]any{"type": "integer"},
		},
	}
	fact := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"text", "origin", "citations"},
		"properties": map[string]any{
			"text":      map[string]any{"type": "string"},
			"origin":    map[string]any{"type": "string", "enum": []string{"user_declared", "model_inferred"}},
			"citations": map[string]any{"type": "array", "items": citation},
		},
	}
	check := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"invariant", "method", "observation", "citations"},
		"properties": map[string]any{
			"invariant":   map[string]any{"type": "string"},
			"method":      map[string]any{"type": "string"},
			"observation": map[string]any{"type": "string"},
			"citations":   map[string]any{"type": "array", "items": citation},
		},
	}
	mechProp := map[string]any{"type": "string"}
	if len(p.MechanismKeys) > 0 {
		mechProp["enum"] = p.MechanismKeys
	}
	entryProp := map[string]any{"type": "string"}
	if c.Entry.ID != "" {
		entryProp["enum"] = []string{c.Entry.ID}
	}
	identityProp := map[string]any{"type": "string"}
	if c.Identity != "" {
		identityProp["enum"] = []string{c.Identity}
	}
	candidate := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required": []string{
			"local_id", "entry_id", "target_id", "mechanism_key", "root_cause", "anchor",
			"principal", "resource", "controlled_input", "conditions",
			"invariant", "suspected_mechanism", "prediction", "experiment",
			"existing_controls", "counterarguments",
		},
		"properties": map[string]any{
			"local_id":            map[string]any{"type": "string"},
			"entry_id":            entryProp,
			"target_id":           map[string]any{"type": "string"},
			"mechanism_key":       mechProp,
			"root_cause":          citation,
			"anchor":              map[string]any{"type": "string"},
			"principal":           fact,
			"resource":            fact,
			"controlled_input":    fact,
			"conditions":          map[string]any{"type": "array", "items": fact},
			"invariant":           map[string]any{"type": "string"},
			"suspected_mechanism": map[string]any{"type": "string"},
			"prediction":          map[string]any{"type": "string"},
			"experiment":          map[string]any{"type": "string"},
			"existing_controls":   map[string]any{"type": "string"},
			"counterarguments":    map[string]any{"type": "string"},
			"harness":             map[string]any{"type": "object"},
			"probes": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"benign", "breakout"},
				"properties": map[string]any{
					"benign":   map[string]any{"type": "string"},
					"breakout": map[string]any{"type": "string"},
				},
			},
		},
	}
	if p.Oracle == "object-exposure" {
		candidate["required"] = append(candidate["required"].([]string), "probes")
	}
	doc := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"schema_version", "input_identity", "conclusion", "reason", "checks", "candidates", "gaps"},
		"properties": map[string]any{
			"schema_version": map[string]any{"type": "string", "enum": []string{ResultSchema}},
			"input_identity": identityProp,
			"conclusion":     map[string]any{"type": "string", "enum": []string{"candidates", "no_candidate", "blocked", "deferred"}},
			"reason":         map[string]any{"type": "string"},
			"checks":         map[string]any{"type": "array", "items": check},
			"candidates":     map[string]any{"type": "array", "items": candidate},
			"gaps":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	}
	raw, _ := json.Marshal(doc)
	return &llm.JSONSchema{Name: "tekmerion_hunt_result_1", Strict: false, Schema: raw}
}
