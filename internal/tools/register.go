// Package tools registers the MCP tools and the handlers that serve them.
package tools

import "github.com/modelcontextprotocol/go-sdk/mcp"

// Register adds all MCP tools to the server.
func Register(server *mcp.Server, deps *Deps) {
	registerScan(server, deps)
	registerFindings(server, deps)
	registerHistory(server, deps)
	registerStatus(server, deps)
	registerAI(server, deps)
	registerSBOM(server, deps)
}
