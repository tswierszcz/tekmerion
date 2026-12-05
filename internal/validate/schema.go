package validate

import (
	"encoding/json"

	"github.com/tswierszcz/tekmerion/internal/llm"
)

// ResponseSchema returns a strict provider-side JSON Schema for
// tekmerion-validate-result-1. When claims are supplied, claims[].claim is
// constrained to the exact claim IDs in the context so models cannot invent
// unknown claim identifiers. Local ParseOutput remains authoritative.
func ResponseSchema(c Context) *llm.JSONSchema {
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
	claimIDProp := map[string]any{"type": "string"}
	if len(c.Claims) > 0 {
		ids := make([]string, len(c.Claims))
		for i, cl := range c.Claims {
			ids[i] = cl.ID
		}
		claimIDProp["enum"] = ids
	}
	assessment := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"claim", "status", "observation", "citations", "evidence"},
		"properties": map[string]any{
			"claim":       claimIDProp,
			"status":      map[string]any{"type": "string", "enum": []string{"supported", "refuted", "unresolved"}},
			"observation": map[string]any{"type": "string"},
			"citations":   map[string]any{"type": "array", "items": citation},
			"evidence":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	}
	control := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"text", "citations"},
		"properties": map[string]any{
			"text":      map[string]any{"type": "string"},
			"citations": map[string]any{"type": "array", "items": citation},
		},
	}
	identityProp := map[string]any{"type": "string"}
	if c.Identity != "" {
		identityProp["enum"] = []string{c.Identity}
	}
	doc := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"schema_version", "input_identity", "decision", "reason", "claims", "controls", "unresolved_facts", "gaps"},
		"properties": map[string]any{
			"schema_version":   map[string]any{"type": "string", "enum": []string{ResultSchema}},
			"input_identity":   identityProp,
			"decision":         map[string]any{"type": "string", "enum": []string{"supported", "refuted", "unresolved"}},
			"reason":           map[string]any{"type": "string"},
			"claims":           map[string]any{"type": "array", "items": assessment},
			"controls":         map[string]any{"type": "array", "items": control},
			"unresolved_facts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"gaps":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	}
	raw, _ := json.Marshal(doc)
	return &llm.JSONSchema{Name: "tekmerion_validate_result_1", Strict: true, Schema: raw}
}
