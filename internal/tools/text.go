package tools

import "github.com/modelcontextprotocol/go-sdk/mcp"

// textOutput satisfies mcp.AddTool's output type parameter.
// The payload is always markdown text.
type textOutput struct{}

func textResult(message string) (*mcp.CallToolResult, textOutput, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: message}},
	}, textOutput{}, nil
}

func toolError(message string) (*mcp.CallToolResult, textOutput, error) {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: message}},
	}, textOutput{}, nil
}
