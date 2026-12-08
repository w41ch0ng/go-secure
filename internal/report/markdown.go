// Package report formats scan results as markdown for MCP tool responses and the CLI.
package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

// Summary formats a scan report as agent-readable markdown for MCP tool responses.
func Summary(report *domain.ScanReport) string {
	if report == nil {
		return "No scan has been run yet."
	}

	counts := domain.CountBySeverity(report.Findings)
	var b strings.Builder

	fmt.Fprintf(&b, "# Security Posture Summary\n\n")
	fmt.Fprintf(&b, "**Target:** `%s`\n", report.Target.Path)
	if report.ID > 0 {
		fmt.Fprintf(&b, "**Scan:** #%d\n", report.ID)
	}
	fmt.Fprintf(&b, "**Scanned:** %s → %s (%s)\n\n",
		report.StartedAt.Format(time.RFC3339),
		report.FinishedAt.Format(time.RFC3339),
		report.FinishedAt.Sub(report.StartedAt).Round(time.Millisecond),
	)

	fmt.Fprintf(&b, "## Findings by severity\n\n")
	for _, sev := range []domain.Severity{
		domain.SeverityCritical,
		domain.SeverityHigh,
		domain.SeverityMedium,
		domain.SeverityLow,
		domain.SeverityInfo,
		domain.SeverityUnknown,
	} {
		if n := counts[sev]; n > 0 {
			fmt.Fprintf(&b, "- **%s:** %d\n", sev, n)
		}
	}
	if len(report.Findings) == 0 {
		b.WriteString("- No findings reported\n")
	}

	b.WriteString("\n## Scanner status\n\n")
	for name, meta := range report.ScannerMeta {
		fmt.Fprintf(&b, "- **%s:** %s\n", name, meta)
	}

	if top := topFindings(report.Findings, 5); len(top) > 0 {
		b.WriteString("\n## Top findings\n\n")
		for _, f := range top {
			b.WriteString(formatFindingLine(f))
			b.WriteString("\n")
		}
	}

	b.WriteString("\n_Next: `list_findings` — then let the host agent triage and fix (optional: `explain_finding` / `suggest_remediation` heuristics)._ \n")
	return b.String()
}

// ListScans lists recent scans, newest first.
func ListScans(scans []domain.ScanSummary) string {
	if len(scans) == 0 {
		return "No scans stored yet. Run `scan_repository` or `go-secure scan` first.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Scan history (%d)\n\n", len(scans))
	for _, s := range scans {
		fmt.Fprintf(&b, "- **#%d** `%s` (finished %s, %d findings)\n",
			s.ID,
			s.TargetPath,
			s.FinishedAt.UTC().Format(time.RFC3339),
			s.FindingCount,
		)
	}
	b.WriteString("\n_Follow-up tools read the newest scan._\n")
	return b.String()
}

// ListFindings lists findings at or above minSeverity.
// An unknown minSeverity means no filter.
func ListFindings(findings []domain.Finding, minSeverity domain.Severity) string {
	filtered := filterBySeverity(findings, minSeverity)
	if len(filtered) == 0 {
		if minSeverity != domain.SeverityUnknown {
			return fmt.Sprintf("No findings at or above **%s** severity.", minSeverity)
		}
		return "No findings to display."
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Findings (%d)\n\n", len(filtered))
	for _, f := range filtered {
		b.WriteString(formatFindingBlock(f))
		b.WriteString("\n")
	}
	return b.String()
}

func ScannerStatus(status map[string]bool) string {
	var b strings.Builder
	b.WriteString("# Scanner availability\n\n")
	for name, ok := range status {
		state := "unavailable"
		if ok {
			state = "available"
		}
		fmt.Fprintf(&b, "- **%s:** %s\n", name, state)
	}
	b.WriteString("\nInstall [Semgrep](https://semgrep.dev/), [Trivy](https://trivy.dev/), and [OpenSSF Scorecard](https://scorecard.dev/) for full coverage. Scorecard is optional. The `deps` scanner is always available for Go projects.\n")
	return b.String()
}

func formatFindingLine(f domain.Finding) string {
	loc := f.Location()
	if loc != "" {
		return fmt.Sprintf("- **[%s] %s** (`%s`) — %s, `%s`", f.Severity, f.Title, f.ID, f.Scanner, loc)
	}
	return fmt.Sprintf("- **[%s] %s** (`%s`) — %s", f.Severity, f.Title, f.ID, f.Scanner)
}

func formatFindingBlock(f domain.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## [%s] %s\n", f.Severity, f.Title)
	fmt.Fprintf(&b, "- **ID:** `%s` _(use with `explain_finding` / `suggest_remediation`)_\n", f.ID)
	fmt.Fprintf(&b, "- **Scanner:** %s\n", f.Scanner)
	fmt.Fprintf(&b, "- **Category:** %s\n", f.Category)
	if f.RuleID != "" {
		fmt.Fprintf(&b, "- **Rule:** %s\n", f.RuleID)
	}
	if loc := f.Location(); loc != "" {
		fmt.Fprintf(&b, "- **Location:** `%s`\n", loc)
	}
	if f.Package != "" {
		fmt.Fprintf(&b, "- **Package:** %s", f.Package)
		if f.Version != "" {
			fmt.Fprintf(&b, " @ %s", f.Version)
		}
		b.WriteString("\n")
	}
	if f.FixedVersion != "" {
		fmt.Fprintf(&b, "- **Fixed version:** %s\n", f.FixedVersion)
	}
	if f.CVE != "" {
		fmt.Fprintf(&b, "- **CVE:** %s\n", f.CVE)
	}
	if f.Description != "" {
		fmt.Fprintf(&b, "\n%s\n", f.Description)
	}
	if len(f.References) > 0 {
		b.WriteString("\n**References:**\n")
		for _, ref := range f.References {
			fmt.Fprintf(&b, "- %s\n", ref)
		}
	}
	return b.String()
}

func filterBySeverity(findings []domain.Finding, min domain.Severity) []domain.Finding {
	if min == domain.SeverityUnknown {
		out := make([]domain.Finding, len(findings))
		copy(out, findings)
		return out
	}
	var out []domain.Finding
	for _, f := range findings {
		if f.Severity.AtLeast(min) {
			out = append(out, f)
		}
	}
	domain.SortFindings(out)
	return out
}

func topFindings(findings []domain.Finding, n int) []domain.Finding {
	if len(findings) <= n {
		return findings
	}
	out := make([]domain.Finding, n)
	copy(out, findings[:n])
	return out
}
