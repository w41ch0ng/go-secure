package tools

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/report"
)

func registerStatus(server *mcp.Server, deps *Deps) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "check_scanner_status",
		Description: "Report which security scanners are available on PATH.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, textOutput, error) {
		status := deps.Orchestrator.ScannerStatus()
		return textResult(report.ScannerStatus(status))
	})
}
