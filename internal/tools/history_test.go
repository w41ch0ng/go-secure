package tools

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/history"
)

func TestReportLoadsLatestFromHistory(t *testing.T) {
	store := openHistory(t)
	started := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	saved := &domain.ScanReport{
		Target:     domain.ScanTarget{Path: "/repo"},
		StartedAt:  started,
		FinishedAt: started.Add(time.Second),
		Findings: []domain.Finding{{
			ID:    "semgrep-1",
			Title: "from history",
		}},
	}
	if _, err := store.Save(context.Background(), saved); err != nil {
		t.Fatal(err)
	}

	d := &Deps{History: store}
	f, err := d.lookupFinding(context.Background(), "semgrep-1")
	if err != nil {
		t.Fatal(err)
	}
	if f.Title != "from history" {
		t.Fatalf("title = %q", f.Title)
	}

	again, err := d.report(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if again.ID == 0 {
		t.Fatal("expected loaded scan id to stay cached")
	}
}

func TestMemoryReportWinsOverHistory(t *testing.T) {
	store := openHistory(t)
	started := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if _, err := store.Save(context.Background(), &domain.ScanReport{
		Target:     domain.ScanTarget{Path: "/repo"},
		StartedAt:  started,
		FinishedAt: started,
		Findings:   []domain.Finding{{ID: "semgrep-1", Title: "stored"}},
	}); err != nil {
		t.Fatal(err)
	}

	d := &Deps{History: store}
	d.setReport(&domain.ScanReport{
		Findings: []domain.Finding{{ID: "trivy-1", Title: "in memory"}},
	})

	f, err := d.lookupFinding(context.Background(), "trivy-1")
	if err != nil {
		t.Fatal(err)
	}
	if f.Title != "in memory" {
		t.Fatalf("title = %q", f.Title)
	}
	if _, err := d.lookupFinding(context.Background(), "semgrep-1"); err == nil {
		t.Fatal("in-memory scan should hide the stored finding")
	}
}

func openHistory(t *testing.T) *history.Store {
	t.Helper()
	store, err := history.Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}
