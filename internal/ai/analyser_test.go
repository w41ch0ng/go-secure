package ai

import (
	"context"
	"strings"
	"testing"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func TestHeuristicExplainFinding(t *testing.T) {
	h := NewHeuristic()
	msg, err := h.ExplainFinding(context.Background(), domain.Finding{
		Title:    "CVE-2024-1",
		Severity: domain.SeverityHigh,
		Category: domain.CategorySCA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "CVE-2024-1") {
		t.Fatalf("unexpected message: %s", msg)
	}
}

func TestHeuristicExplainSASTExecCommand(t *testing.T) {
	h := NewHeuristic()
	msg, err := h.ExplainFinding(context.Background(), domain.Finding{
		ID:       "semgrep-1",
		Title:    "dangerous-exec-command",
		Severity: domain.SeverityHigh,
		Category: domain.CategorySAST,
		RuleID:   "go.lang.security.audit.dangerous-exec-command.dangerous-exec-command",
		File:     "run.go",
		Line:     20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "exec.Command") {
		t.Fatalf("expected exec.Command context: %s", msg)
	}
	if !strings.Contains(msg, "semgrep-1") {
		t.Fatal("expected finding ID in output")
	}
}

func TestHeuristicRemediateSAST(t *testing.T) {
	h := NewHeuristic()
	msg, err := h.GenerateRemediation(context.Background(), domain.Finding{
		Category: domain.CategorySAST,
		RuleID:   "go.lang.security.audit.dangerous-exec-command.dangerous-exec-command",
		Title:    "dangerous-exec-command",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "target.Path") {
		t.Fatalf("unexpected message: %s", msg)
	}
}

func TestHeuristicSummarisePosture(t *testing.T) {
	h := NewHeuristic()
	msg, err := h.SummarisePosture(context.Background(), &domain.ScanReport{
		Findings: []domain.Finding{
			{Severity: domain.SeverityCritical, Title: "x"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "Critical risk") {
		t.Fatalf("unexpected message: %s", msg)
	}
}
