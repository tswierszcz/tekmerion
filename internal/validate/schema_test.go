package validate

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tswierszcz/tekmerion/internal/hunt"
	"github.com/tswierszcz/tekmerion/internal/llm"
	"github.com/tswierszcz/tekmerion/internal/recon"
)

func TestStageResponseSchemasValid(t *testing.T) {
	ctx := Context{
		Claims: []Claim{
			{ID: "o1.principal", Text: "p"},
			{ID: "o1.condition-1", Text: "c1"},
		},
	}
	vSchema := ResponseSchema(ctx)
	if !vSchema.Strict || vSchema.Name != "tekmerion_validate_result_1" {
		t.Fatalf("unexpected validate schema header: %+v", vSchema)
	}
	if !strings.Contains(string(vSchema.Schema), `"o1.condition-1"`) || !strings.Contains(string(vSchema.Schema), `"o1.principal"`) {
		t.Fatalf("validate schema did not pin claim IDs: %s", vSchema.Schema)
	}

	p, err := recon.SelectProperty("xml-external-entity")
	if err != nil {
		t.Fatal(err)
	}
	hSchema := hunt.ResponseSchema(p, hunt.Context{Identity: "sha256:test"})
	if !strings.Contains(string(hSchema.Schema), `"external-entity-enabled"`) {
		t.Fatalf("hunt schema did not pin property mechanism_keys: %s", hSchema.Schema)
	}

	rSchema := recon.ResponseSchema()
	for name, sc := range map[string]*llm.JSONSchema{"recon": rSchema, "hunt": hSchema, "validate": vSchema} {
		var obj map[string]any
		if err := json.Unmarshal(sc.Schema, &obj); err != nil {
			t.Fatalf("%s schema invalid JSON: %v", name, err)
		}
		req := llm.Request{
			Role: name, Model: "m", Provider: "p", PromptRevision: "r1",
			Messages: []llm.Message{{Role: "user", Content: "hi"}}, InputTokenBound: 100, MaxOutputTokens: 50,
			JSONOutput: true, ResponseSchema: sc,
		}
		if err := req.Validate(); err != nil {
			t.Errorf("%s request with ResponseSchema rejected: %v", name, err)
		}
	}
}
