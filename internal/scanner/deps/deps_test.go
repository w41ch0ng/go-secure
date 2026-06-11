package deps

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func TestScanGoMod(t *testing.T) {
	dir := t.TempDir()
	mod := `module example.com/test

go 1.22

require (
	github.com/foo/bar v1.2.3
	golang.org/x/sync v0.20.0 // indirect
)
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}

	s := New()
	result, err := s.Scan(context.Background(), domain.ScanTarget{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if result.Skipped {
		t.Fatalf("unexpected skip: %s", result.Reason)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(result.Findings))
	}
}

func TestScanNoGoMod(t *testing.T) {
	dir := t.TempDir()
	s := New()
	result, err := s.Scan(context.Background(), domain.ScanTarget{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Skipped {
		t.Fatal("expected skip when go.mod missing")
	}
}
