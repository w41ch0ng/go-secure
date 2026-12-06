package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/domain"
)

// registerAI adds optional heuristic MCP tools; fallbacks for agent hosts.
func registerAI(server *mcp.Server, deps *Deps) {
	type findingIn struct {
		FindingID string `json:"finding_id" jsonschema:"ID from list_findings (e.g. trivy-1, semgrep-2, scorecard-1, deps-1)"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "explain_finding",
		Description: "Heuristic explanation of a finding from the last scan (host LLM usually does better).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in findingIn) (*mcp.CallToolResult, textOutput, error) {
		f, err := deps.lookupFinding(in.FindingID)
		if err != nil {
			return toolError(err.Error())
		}
		msg, err := deps.Analyser.ExplainFinding(ctx, *f)
		if err != nil {
			return toolError(fmt.Sprintf("explain: %v", err))
		}
		return textResult(msg)
	})

	type prioritiseIn struct {
		MinSeverity string `json:"min_severity,omitempty" jsonschema:"minimum severity: critical, high, medium, low, info (default: all)"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "prioritise_findings",
		Description: "Rank findings from the last scan by severity (heuristic fallback).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in prioritiseIn) (*mcp.CallToolResult, textOutput, error) {
		report := deps.getReport()
		if report == nil {
			return toolError("No scan results yet. Run scan_repository first.")
		}
		findings := filterFindingsBySeverity(report.Findings, domain.ParseSeverity(in.MinSeverity))
		msg, err := deps.Analyser.PrioritiseFindings(ctx, findings)
		if err != nil {
			return toolError(fmt.Sprintf("prioritise: %v", err))
		}
		return textResult(msg)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "suggest_remediation",
		Description: "Heuristic fix suggestion for a finding from the last scan (host LLM usually does better).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in findingIn) (*mcp.CallToolResult, textOutput, error) {
		f, err := deps.lookupFinding(in.FindingID)
		if err != nil {
			return toolError(err.Error())
		}
		msg, err := deps.Analyser.GenerateRemediation(ctx, *f)
		if err != nil {
			return toolError(fmt.Sprintf("remediate: %v", err))
		}
		return textResult(msg)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "analyse_posture",
		Description: "Short risk headline from the last scan (heuristic fallback; see get_security_summary for details).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, textOutput, error) {
		report := deps.getReport()
		if report == nil {
			return toolError("No scan results yet. Run scan_repository first.")
		}
		msg, err := deps.Analyser.SummarisePosture(ctx, report)
		if err != nil {
			return toolError(fmt.Sprintf("posture: %v", err))
		}
		return textResult(msg)
	})
}

func (d *Deps) lookupFinding(id string) (*domain.Finding, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("finding_id is required")
	}
	report := d.getReport()
	if report == nil {
		return nil, fmt.Errorf("no scan results yet. Run scan_repository first")
	}
	for i := range report.Findings {
		if report.Findings[i].ID == id {
			return &report.Findings[i], nil
		}
	}
	return nil, fmt.Errorf("finding %q not found in last scan", id)
}

func filterFindingsBySeverity(findings []domain.Finding, min domain.Severity) []domain.Finding {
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
	return out
}
