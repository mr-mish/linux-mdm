package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
)

// The generated reference must match the catalog, so docs can't drift from
// the code. Run `go run ./internal/docgen` after changing a catalog entry.
func TestReferenceUpToDate(t *testing.T) {
	have, err := os.ReadFile(filepath.Join(repoRoot(), Page))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, Render(registry.Catalog())) {
		t.Fatalf("%s is out of date: run go run ./internal/docgen", Page)
	}
}

func TestEveryDomainDocumented(t *testing.T) {
	page := string(Render(registry.Catalog()))
	for _, e := range registry.Entries {
		if !bytes.Contains([]byte(page), []byte("`"+e.Schema.Domain+"`")) {
			t.Errorf("%s missing from the reference", e.Schema.Domain)
		}
	}
}
