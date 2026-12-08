package history

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func TestSaveLatestAndList(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if latest, err := store.Latest(ctx); err != nil || latest != nil {
		t.Fatalf("empty latest = %#v, %v", latest, err)
	}
	listed, err := store.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("empty list = %#v", listed)
	}

	started := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	first := sampleReport("/repo/a", started, []domain.Finding{
		{
			ID:           "semgrep-1",
			Title:        "rule",
			Description:  "line one\nline two",
			Severity:     domain.SeverityHigh,
			Category:     domain.CategorySAST,
			Scanner:      "semgrep",
			RuleID:       "rule.id",
			File:         "a.go",
			Line:         10,
			CVE:          "CVE-2026-1",
			Package:      "example.com/mod",
			Version:      "v1.0.0",
			FixedVersion: "v1.2.0",
			References:   []string{"https://example.com/rule"},
		},
	})
	first.ScannerMeta = map[string]string{"semgrep": "ok (1 findings)", "scorecard": "skipped: scorecard not found on PATH"}

	id1, err := store.Save(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if id1 <= 0 {
		t.Fatalf("id = %d", id1)
	}

	second := sampleReport("/repo/b", started.Add(time.Minute), nil)
	id2, err := store.Save(ctx, second)
	if err != nil {
		t.Fatal(err)
	}

	latest, err := store.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != id2 || latest.Target.Path != "/repo/b" {
		t.Fatalf("latest = %#v", latest)
	}
	if len(latest.Findings) != 0 {
		t.Fatalf("findings = %#v", latest.Findings)
	}

	rows, err := store.List(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != id2 || rows[0].TargetPath != "/repo/b" || rows[0].FindingCount != 0 {
		t.Fatalf("list limit = %#v", rows)
	}
	if !rows[0].FinishedAt.Equal(second.FinishedAt.UTC()) {
		t.Fatalf("finished = %s", rows[0].FinishedAt)
	}

	all, err := store.List(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != id2 || all[1].ID != id1 || all[1].FindingCount != 1 {
		t.Fatalf("list = %#v", all)
	}
}

func TestLatestRoundTrip(t *testing.T) {
	store := openTestStore(t)
	started := time.Date(2026, 12, 8, 15, 4, 5, 123456789, time.UTC)
	report := sampleReport("/work/proj", started, []domain.Finding{
		{
			ID:           "trivy-1",
			Title:        "vuln",
			Description:  "detail",
			Severity:     domain.SeverityCritical,
			Category:     domain.CategorySCA,
			Scanner:      "trivy",
			RuleID:       "CVE-2026-9",
			File:         "go.mod",
			Line:         4,
			CVE:          "CVE-2026-9",
			Package:      "example.com/lib",
			Version:      "v0.1.0",
			FixedVersion: "v0.1.1",
			References:   []string{"https://example.com/cve"},
		},
		{
			ID:       "scorecard-1",
			Title:    "Branch-Protection",
			Severity: domain.SeverityInfo,
			Category: domain.CategoryScorecard,
			Scanner:  "scorecard",
			RuleID:   "Branch-Protection",
		},
	})
	report.ScannerMeta = map[string]string{"trivy": "ok (1 findings)"}

	if _, err := store.Save(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	got, err := store.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == 0 || got.Target.Path != "/work/proj" {
		t.Fatalf("report = %#v", got)
	}
	if !got.StartedAt.Equal(started) || !got.FinishedAt.Equal(report.FinishedAt.UTC()) {
		t.Fatalf("times = %s %s", got.StartedAt, got.FinishedAt)
	}
	if got.ScannerMeta["trivy"] != "ok (1 findings)" {
		t.Fatalf("meta = %#v", got.ScannerMeta)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %#v", got.Findings)
	}
	f := got.Findings[0]
	if f.ID != "trivy-1" || f.Line != 4 || f.FixedVersion != "v0.1.1" || f.Package != "example.com/lib" {
		t.Fatalf("finding = %#v", f)
	}
	if len(f.References) != 1 || f.References[0] != "https://example.com/cve" {
		t.Fatalf("references = %#v", f.References)
	}
	if f.Description != "detail" || f.Category != domain.CategorySCA {
		t.Fatalf("finding = %#v", f)
	}
	if got.Findings[1].RuleID != "Branch-Protection" || got.Findings[1].Severity != domain.SeverityInfo {
		t.Fatalf("second = %#v", got.Findings[1])
	}
}

func TestLatestRejectsBadTimestamp(t *testing.T) {
	store := openTestStore(t)
	_, err := store.db.Exec(`
		INSERT INTO scans (target_path, started_at, finished_at, finding_count, scanner_meta, findings)
		VALUES ('/repo', 'not-a-time', '2026-12-08T00:00:00Z', 0, '{}', '[]')`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Latest(context.Background()); err == nil {
		t.Fatal("expected timestamp error")
	}
}

func TestNormalizeLimit(t *testing.T) {
	if NormalizeLimit(0) != DefaultListLimit || NormalizeLimit(-3) != DefaultListLimit {
		t.Fatal("expected default limit")
	}
	if NormalizeLimit(MaxListLimit+5) != MaxListLimit {
		t.Fatal("expected max limit")
	}
	if NormalizeLimit(7) != 7 {
		t.Fatal("expected exact limit")
	}
}

func TestSaveRejectsNil(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.Save(context.Background(), nil); err == nil {
		t.Fatal("expected error")
	}
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func sampleReport(path string, started time.Time, findings []domain.Finding) *domain.ScanReport {
	return &domain.ScanReport{
		Target:     domain.ScanTarget{Path: path},
		StartedAt:  started,
		FinishedAt: started.Add(2 * time.Second),
		Findings:   findings,
	}
}
