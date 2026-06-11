package tools

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/w41ch0ng/go-secure/internal/domain"
)

func registerSBOM(server *mcp.Server, deps *Deps) {
	type sbomIn struct {
		Path string `json:"path,omitempty" jsonschema:"repository path (default: GO_SECURE_TARGET or cwd)"`
	}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "generate_sbom",
		Description: "Generate a CycloneDX SBOM for a repository path using Trivy. Requires trivy on PATH.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in sbomIn) (*mcp.CallToolResult, textOutput, error) {
		if deps.SBOM == nil {
			return toolError("SBOM generator not configured.")
		}
		if !deps.SBOM.Available() {
			return toolError("trivy not found on PATH. Install Trivy to generate SBOMs.")
		}

		path := in.Path
		if path == "" {
			path = deps.DefaultPath
		}

		doc, err := deps.SBOM.Generate(ctx, domain.ScanTarget{Path: path})
		if err != nil {
			return toolError(fmt.Sprintf("sbom: %v", err))
		}
		deps.setSBOM(doc)

		preview := string(doc.Content)
		if len(preview) > 2000 {
			preview = preview[:2000] + "\n\n… (truncated)"
		}
		msg := fmt.Sprintf("# SBOM generated\n\n**Format:** %s\n**Size:** %d bytes\n\n```json\n%s\n```\n",
			doc.Format, len(doc.Content), preview)
		return textResult(msg)
	})
}
