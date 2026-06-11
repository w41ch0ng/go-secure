package tools

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/report"
)

func registerFindings(server *mcp.Server, deps *Deps) {
	type listIn struct {
		MinSeverity string `json:"min_severity,omitempty" jsonschema:"minimum severity filter: critical, high, medium, low, info"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_findings",
		Description: "List findings from the most recent scan_repository run, optionally filtered by minimum severity.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in listIn) (*mcp.CallToolResult, textOutput, error) {
		scanReport := deps.getReport()
		if scanReport == nil {
			return toolError("No scan results yet. Run scan_repository first.")
		}

		min := domain.ParseSeverity(in.MinSeverity)
		msg := report.ListFindings(scanReport.Findings, min)
		return textResult(msg)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_security_summary",
		Description: "Return a security posture summary from the most recent scan.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, textOutput, error) {
		scanReport := deps.getReport()
		if scanReport == nil {
			return toolError("No scan results yet. Run scan_repository first.")
		}
		return textResult(report.Summary(scanReport))
	})
}
