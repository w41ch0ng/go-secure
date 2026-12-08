package tools

import (
	"context"
	"testing"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func TestLookupFinding(t *testing.T) {
	d := &Deps{}
	d.setReport(&domain.ScanReport{
		Findings: []domain.Finding{
			{ID: "semgrep-1", Title: "test rule"},
		},
	})

	f, err := d.lookupFinding(context.Background(), "semgrep-1")
	if err != nil {
		t.Fatal(err)
	}
	if f.Title != "test rule" {
		t.Fatalf("title = %q", f.Title)
	}

	if _, err := d.lookupFinding(context.Background(), "missing"); err == nil {
		t.Fatal("expected error for missing id")
	}
	if _, err := d.lookupFinding(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty id")
	}
}

func TestFilterFindingsBySeverity(t *testing.T) {
	findings := []domain.Finding{
		{ID: "1", Severity: domain.SeverityHigh},
		{ID: "2", Severity: domain.SeverityInfo},
	}
	out := filterFindingsBySeverity(findings, domain.SeverityHigh)
	if len(out) != 1 || out[0].ID != "1" {
		t.Fatalf("got %#v", out)
	}
}
