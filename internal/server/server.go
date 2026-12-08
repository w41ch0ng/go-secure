// Package server wires the orchestrator and MCP tools into a stdio server.
package server

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/ai"
	"github.com/w41ch0ng/go-secure/internal/config"
	"github.com/w41ch0ng/go-secure/internal/orchestrator"
	"github.com/w41ch0ng/go-secure/internal/scanner"
	"github.com/w41ch0ng/go-secure/internal/scanner/sbom"
	"github.com/w41ch0ng/go-secure/internal/tools"
)

const (
	Name    = "go-secure"
	Version = "0.1.0"
)

type Config struct {
	App     config.Config
	History tools.ScanHistory
}

// New wires the scan orchestrator and MCP tools into a server that is ready to run.
// The host LLM drives explain and fix workflows.
func New(cfg Config) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: Name, Version: Version}, nil)
	reg := scanner.NewRegistry(scanner.Options{IncludeSecrets: cfg.App.IncludeSecrets})
	orch := orchestrator.New(reg, cfg.App.ScanTimeout)
	deps := &tools.Deps{
		Orchestrator: orch,
		Analyser:     ai.NewHeuristic(),
		SBOM:         sbom.New(scanner.TrivyCommand),
		History:      cfg.History,
		DefaultPath:  cfg.App.TargetPath,
	}
	tools.Register(srv, deps)
	return srv
}

// Run blocks on the stdio transport until the MCP host disconnects.
func Run(ctx context.Context, srv *mcp.Server) error {
	return srv.Run(ctx, &mcp.StdioTransport{})
}
