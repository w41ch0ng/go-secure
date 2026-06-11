package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner"
)

func TestScanAggregatesDeps(t *testing.T) {
	dir := t.TempDir()
	mod := "module test.local/go-secure\n\ngo 1.22\n\nrequire github.com/example/pkg v0.1.0\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := scanner.NewRegistry(scanner.Options{})
	orch := New(reg, 30*time.Second)
	report, err := orch.Scan(context.Background(), domain.ScanTarget{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected dependency findings")
	}
	if report.ScannerMeta["deps"] == "" {
		t.Fatal("expected deps scanner metadata")
	}
}
