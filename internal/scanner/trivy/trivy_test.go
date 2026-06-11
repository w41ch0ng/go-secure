package trivy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func TestParseOutputSample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := parseOutput(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(findings))
	}

	byCat := map[domain.Category]int{}
	for _, f := range findings {
		byCat[f.Category]++
	}
	if byCat[domain.CategorySCA] != 1 || byCat[domain.CategoryConfig] != 1 || byCat[domain.CategorySecret] != 1 {
		t.Fatalf("category counts = %v", byCat)
	}

	var sca domain.Finding
	for _, f := range findings {
		if f.Category == domain.CategorySCA {
			sca = f
			break
		}
	}
	if sca.CVE != "CVE-2024-1234" || sca.FixedVersion != "1.0.1" {
		t.Fatalf("sca finding: %+v", sca)
	}
}

func TestParseOutputEmpty(t *testing.T) {
	findings, err := parseOutput([]byte(`{"Results":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("got %d findings, want 0", len(findings))
	}
}
