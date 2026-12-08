package tools

import "github.com/modelcontextprotocol/go-sdk/mcp"

// adds all MCP tools to server.
func Register(server *mcp.Server, deps *Deps) {
	registerScan(server, deps)
	registerFindings(server, deps)
	registerHistory(server, deps)
	registerStatus(server, deps)
	registerAI(server, deps)
	registerSBOM(server, deps)
}
