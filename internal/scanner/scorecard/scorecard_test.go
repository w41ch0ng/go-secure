package scorecard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	if len(findings) != 5 {
		t.Fatalf("got %d findings, want 5 (full pass omitted)", len(findings))
	}

	byRule := map[string]domain.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
		if f.Scanner != "scorecard" {
			t.Fatalf("scanner = %q", f.Scanner)
		}
		if f.Category != domain.CategoryScorecard {
			t.Fatalf("category = %q", f.Category)
		}
	}
	if _, ok := byRule["Binary-Artifacts"]; ok {
		t.Fatal("score 10 should be omitted")
	}

	branch := byRule["Branch-Protection"]
	if branch.ID != "scorecard-1" {
		t.Fatalf("id = %q, want scorecard-1 (passes do not consume an id)", branch.ID)
	}
	if branch.Severity != domain.SeverityCritical {
		t.Fatalf("branch severity = %q", branch.Severity)
	}
	if !strings.Contains(branch.Description, "branch protection is not maximal") {
		t.Fatalf("description = %q", branch.Description)
	}
	if !strings.Contains(branch.Description, "branch protection not enabled on branch main") {
		t.Fatalf("description missing detail: %q", branch.Description)
	}
	if len(branch.References) != 1 || !strings.Contains(branch.References[0], "#branch-protection") {
		t.Fatalf("references = %#v", branch.References)
	}

	if byRule["Code-Review"].Severity != domain.SeverityHigh {
		t.Fatalf("code review severity = %q", byRule["Code-Review"].Severity)
	}
	if byRule["Pinned-Dependencies"].Severity != domain.SeverityMedium {
		t.Fatalf("pinned severity = %q", byRule["Pinned-Dependencies"].Severity)
	}
	if byRule["Maintained"].Severity != domain.SeverityLow {
		t.Fatalf("maintained severity = %q", byRule["Maintained"].Severity)
	}
	signed := byRule["Signed-Releases"]
	if signed.Severity != domain.SeverityInfo {
		t.Fatalf("signed releases severity = %q", signed.Severity)
	}
	if signed.ID != "scorecard-5" {
		t.Fatalf("id = %q", signed.ID)
	}
}

func TestSeverityForScore(t *testing.T) {
	tests := []struct {
		score int
		sev   domain.Severity
		ok    bool
	}{
		{10, "", false},
		{11, "", false},
		{9, domain.SeverityLow, true},
		{7, domain.SeverityLow, true},
		{6, domain.SeverityMedium, true},
		{4, domain.SeverityMedium, true},
		{3, domain.SeverityHigh, true},
		{1, domain.SeverityHigh, true},
		{0, domain.SeverityCritical, true},
		{-1, domain.SeverityInfo, true},
	}
	for _, tc := range tests {
		sev, ok := severityForScore(tc.score)
		if ok != tc.ok || sev != tc.sev {
			t.Errorf("severityForScore(%d) = %q, %v; want %q, %v", tc.score, sev, ok, tc.sev, tc.ok)
		}
	}
}

func TestParseOutputOmitsEmptyNameAndCapsDetails(t *testing.T) {
	details := make([]string, maxCheckDetails+2)
	for i := range details {
		details[i] = fmt.Sprintf("line-%d", i)
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{
		"checks": [
			{"name": "  ", "score": 0, "reason": "ignored"},
			{"name": "CI-Tests", "score": 2, "reason": "few tests", "details": ` + string(encoded) + `}
		]
	}`)
	findings, err := parseOutput(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings", len(findings))
	}
	f := findings[0]
	if f.RuleID != "CI-Tests" || f.ID != "scorecard-1" {
		t.Fatalf("finding = %#v", f)
	}
	if !strings.Contains(f.Description, "and 2 more details omitted") {
		t.Fatalf("description = %q", f.Description)
	}
	if !strings.Contains(f.Description, "line-0") || !strings.Contains(f.Description, "line-7") {
		t.Fatalf("description = %q", f.Description)
	}
	if strings.Contains(f.Description, "line-8") {
		t.Fatalf("description kept a capped detail: %q", f.Description)
	}
}

func TestParseOutputRejectsInvalidJSON(t *testing.T) {
	if _, err := parseOutput([]byte(`{"checks":`)); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestScanSkipsWhenMissing(t *testing.T) {
	s := New("scorecard-not-installed")
	res, err := s.Scan(context.Background(), domain.ScanTarget{Path: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Skipped {
		t.Fatalf("skipped = false, reason = %q", res.Reason)
	}
	if !strings.Contains(res.Reason, "not found on PATH") {
		t.Fatalf("reason = %q", res.Reason)
	}
}
