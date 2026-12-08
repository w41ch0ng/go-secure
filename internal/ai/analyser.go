package ai

import (
	"context"
	"fmt"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

// Analyser produces narrative text for the optional MCP tools (explain, remediate, and posture).
// The host LLM is the primary intelligence layer in agent workflows.
// Heuristic is the built-in fallback when those tools are called without a capable agent.
type Analyser interface {
	ExplainFinding(ctx context.Context, f domain.Finding) (string, error)
	PrioritiseFindings(ctx context.Context, findings []domain.Finding) (string, error)
	GenerateRemediation(ctx context.Context, f domain.Finding) (string, error)
	SummarisePosture(ctx context.Context, report *domain.ScanReport) (string, error)
}

// Heuristic implements Analyser with category and rule-aware templates and no external LLM.
type Heuristic struct{}

func NewHeuristic() *Heuristic { return &Heuristic{} }

func (h *Heuristic) ExplainFinding(_ context.Context, f domain.Finding) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Explanation: %s\n\n", f.Title)
	fmt.Fprintf(&b, "**Severity:** %s\n\n", f.Severity)
	b.WriteString(formatFindingContext(f))
	b.WriteString("\n")
	b.WriteString(explainByCategory(f))
	if f.Description != "" {
		fmt.Fprintf(&b, "\n**Scanner detail:** %s\n", f.Description)
	}
	return b.String(), nil
}

func (h *Heuristic) PrioritiseFindings(_ context.Context, findings []domain.Finding) (string, error) {
	if len(findings) == 0 {
		return "No findings to prioritise.", nil
	}
	sorted := make([]domain.Finding, len(findings))
	copy(sorted, findings)
	domain.SortFindings(sorted)

	var b strings.Builder
	b.WriteString("# Prioritised remediation order\n\n")
	for i, f := range sorted {
		if i >= 10 {
			break
		}
		fmt.Fprintf(&b, "%d. **[%s] %s** (`%s`)", i+1, f.Severity, f.Title, f.ID)
		if loc := f.Location(); loc != "" {
			fmt.Fprintf(&b, " — `%s`", loc)
		}
		b.WriteString("\n")
	}
	if len(sorted) > 10 {
		fmt.Fprintf(&b, "\n_%d additional findings — address after the above._\n", len(sorted)-10)
	}
	b.WriteString("\n_Use `explain_finding` or `suggest_remediation` with the IDs above._\n")
	return b.String(), nil
}

func (h *Heuristic) GenerateRemediation(_ context.Context, f domain.Finding) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Remediation: %s\n\n", f.Title)
	b.WriteString(formatFindingContext(f))
	b.WriteString("\n")
	b.WriteString(remediateByCategory(f))
	return b.String(), nil
}

func (h *Heuristic) SummarisePosture(_ context.Context, report *domain.ScanReport) (string, error) {
	if report == nil {
		return "No scan data available.", nil
	}
	counts := domain.CountBySeverity(report.Findings)
	critical := counts[domain.SeverityCritical]
	high := counts[domain.SeverityHigh]

	var posture string
	switch {
	case critical > 0:
		posture = "**Critical risk** — immediate remediation required."
	case high > 0:
		posture = "**Elevated risk** — prioritise high-severity items this sprint."
	case len(report.Findings) > 0:
		posture = "**Moderate exposure** — schedule remediation for open findings."
	default:
		posture = "**Clean scan** — no findings from available scanners."
	}

	var b strings.Builder
	b.WriteString(posture)
	fmt.Fprintf(&b, "\n\n**Total findings:** %d (critical: %d, high: %d, medium: %d, low: %d).",
		len(report.Findings), critical, high,
		counts[domain.SeverityMedium], counts[domain.SeverityLow])

	actionable := 0
	for _, f := range report.Findings {
		if f.Severity.AtLeast(domain.SeverityMedium) && f.Category != domain.CategoryDependency {
			actionable++
		}
	}
	if actionable > 0 {
		fmt.Fprintf(&b, "\n\n**Actionable items (medium+ excluding dependency inventory):** %d — run `prioritise_findings` next.", actionable)
	} else if len(report.Findings) > 0 {
		b.WriteString("\n\nNo medium-or-higher security findings beyond dependency inventory.")
	}
	return b.String(), nil
}
