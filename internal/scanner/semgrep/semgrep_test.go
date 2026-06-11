package semgrep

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
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Scanner != "semgrep" {
		t.Fatalf("scanner = %q", f.Scanner)
	}
	if f.Category != domain.CategorySAST {
		t.Fatalf("category = %q", f.Category)
	}
	if f.Severity != domain.SeverityHigh {
		t.Fatalf("severity = %q, want high (from ERROR)", f.Severity)
	}
	if f.Line != 42 {
		t.Fatalf("line = %d", f.Line)
	}
	if len(f.References) < 1 {
		t.Fatal("expected CWE/OWASP references")
	}
}

func TestParseOutputEmpty(t *testing.T) {
	findings, err := parseOutput([]byte(`{"results":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("got %d findings, want 0", len(findings))
	}
}

func TestParseOutputStringCWE(t *testing.T) {
	raw := `{"results":[{"check_id":"test.rule","path":"a.go","extra":{"message":"test","severity":"WARNING","metadata":{"cwe":"CWE-89"}},"start":{"line":1}}]}`
	findings, err := parseOutput([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings[0].References) != 1 || findings[0].References[0] != "CWE-89" {
		t.Fatalf("references = %v", findings[0].References)
	}
}

func TestMapSemgrepSeverityImpactFallback(t *testing.T) {
	if got := mapSemgrepSeverity("", "HIGH"); got != domain.SeverityHigh {
		t.Fatalf("impact fallback = %q", got)
	}
}
