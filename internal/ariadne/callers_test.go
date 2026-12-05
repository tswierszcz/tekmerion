package ariadne

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestMethodCallersFromContractFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "contracts", "ariadne", "v1", "fixtures", "bundle")
	b, err := LoadBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	write := GraphMethod{Class: "example.archive.Extractor", Name: "writeEntry", Descriptor: "(Ljava/lang/String;)V"}
	extract := GraphMethod{Class: "example.archive.Extractor", Name: "extract", Descriptor: "(Ljava/lang/String;)V"}
	got, err := MethodCallers(dir, b.AnalysisID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[GraphMethod][]GraphMethod{write: {extract}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := MethodCallers(dir, "sha256:other"); err == nil {
		t.Fatal("analysis id mismatch accepted")
	}
}
