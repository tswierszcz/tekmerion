package recon

import (
	"encoding/json"

	"github.com/tswierszcz/tekmerion/internal/llm"
)

// ResponseSchema returns a provider-side JSON Schema for tekmerion-recon-result-1.
// Local Output.Validate remains the authoritative gate; this schema only helps
// routes that support structured outputs avoid structural retries.
func ResponseSchema() *llm.JSONSchema {
	citation := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"path", "sha256", "line_start", "line_end"},
		"properties": map[string]any{
			"path":       map[string]any{"type": "string"},
			"sha256":     map[string]any{"type": "string"},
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
	proposal := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"entry_id", "status", "reason", "citations"},
		"properties": map[string]any{
			"entry_id":  map[string]any{"type": "string"},
			"status":    map[string]any{"type": "string", "enum": []string{"planned", "blocked", "deferred", "out_of_scope"}},
			"reason":    map[string]any{"type": "string"},
			"citations": map[string]any{"type": "array", "items": citation},
		},
	}
	lead := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"question", "entry_id", "status", "observation", "citations"},
		"properties": map[string]any{
			"question":    map[string]any{"type": "string"},
			"entry_id":    map[string]any{"type": "string"},
			"status":      map[string]any{"type": "string", "enum": []string{"dormant", "dark"}},
			"observation": map[string]any{"type": "string"},
			"citations":   map[string]any{"type": "array", "items": citation},
		},
	}
	doc := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required": []string{
			"schema_version", "input_identity", "summary",
			"principals", "resources", "inputs", "transformations", "controls", "assumptions",
			"coverage", "gaps", "negative_space_leads",
		},
		"properties": map[string]any{
			"schema_version":       map[string]any{"type": "string", "enum": []string{ResultSchema}},
			"input_identity":       map[string]any{"type": "string"},
			"summary":              map[string]any{"type": "string"},
			"principals":           map[string]any{"type": "array", "items": fact},
			"resources":            map[string]any{"type": "array", "items": fact},
			"inputs":               map[string]any{"type": "array", "items": fact},
			"transformations":      map[string]any{"type": "array", "items": fact},
			"controls":             map[string]any{"type": "array", "items": fact},
			"assumptions":          map[string]any{"type": "array", "items": fact},
			"coverage":             map[string]any{"type": "array", "items": proposal},
			"gaps":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"negative_space_leads": map[string]any{"type": "array", "items": lead},
		},
	}
	raw, _ := json.Marshal(doc)
	return &llm.JSONSchema{Name: "tekmerion_recon_result_1", Strict: true, Schema: raw}
}
