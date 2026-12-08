package tools

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/report"
)

func registerHistory(server *mcp.Server, deps *Deps) {
	type listIn struct {
		Limit int `json:"limit,omitempty" jsonschema:"number of recent scans to return (default 20, max 100)"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_scans",
		Description: "List recent scans from the local history database (id, path, time, and finding count).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listIn) (*mcp.CallToolResult, textOutput, error) {
		if deps.History == nil {
			return toolError("Scan history is unavailable.")
		}
		scans, err := deps.History.List(ctx, in.Limit)
		if err != nil {
			return toolError(fmt.Sprintf("history: %v", err))
		}
		return textResult(report.ListScans(scans))
	})
}
