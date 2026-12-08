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
		Description: "List findings from the latest scan, optionally filtered by minimum severity. Uses the in-memory scan, or the newest saved scan after a restart.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listIn) (*mcp.CallToolResult, textOutput, error) {
		scanReport, err := deps.requireReport(ctx)
		if err != nil {
			return toolError(err.Error())
		}

		min := domain.ParseSeverity(in.MinSeverity)
		msg := report.ListFindings(scanReport.Findings, min)
		return textResult(msg)
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_security_summary",
		Description: "Return a security posture summary from the latest scan.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, textOutput, error) {
		scanReport, err := deps.requireReport(ctx)
		if err != nil {
			return toolError(err.Error())
		}
		return textResult(report.Summary(scanReport))
	})
}
