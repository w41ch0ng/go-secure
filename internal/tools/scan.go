package tools

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/report"
)

func registerScan(server *mcp.Server, deps *Deps) {
	type scanIn struct {
		Path string `json:"path,omitempty" jsonschema:"repository path to scan (default: GO_SECURE_TARGET or cwd)"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "scan_repository",
		Description: "Run security scanners (Semgrep, Trivy, OpenSSF Scorecard, Go deps) against a repository path and store results for follow-up tools.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in scanIn) (*mcp.CallToolResult, textOutput, error) {
		path := in.Path
		if path == "" {
			path = deps.DefaultPath
		}

		scanReport, err := deps.Orchestrator.Scan(ctx, domain.ScanTarget{Path: path})
		if err != nil {
			return toolError(fmt.Sprintf("scan failed: %v", err))
		}
		deps.setReport(scanReport)

		msg := report.Summary(scanReport)
		return textResult(msg)
	})
}
