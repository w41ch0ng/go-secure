// Package sbom generates a CycloneDX SBOM with Trivy.
package sbom

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner/executil"
)

type Generator struct {
	bin string
}

func New(bin string) *Generator {
	return &Generator{bin: bin}
}

func (g *Generator) Available() bool {
	return executil.CommandAvailable(g.bin)
}

// Generate runs trivy fs --format cyclonedx and returns the raw SBOM bytes.
func (g *Generator) Generate(ctx context.Context, target domain.ScanTarget) (*domain.SBOM, error) {
	if !g.Available() {
		return nil, fmt.Errorf("trivy not found on PATH")
	}
	if target.Path == "" {
		return nil, fmt.Errorf("scan target path is required")
	}

	res, err := executil.Run(ctx, g.bin,
		"fs",
		"--format", "cyclonedx",
		"--quiet",
		target.Path,
	)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 && !executil.FindingsExit(res.ExitCode) {
		return nil, executil.CommandError("trivy sbom", res)
	}
	if len(res.Stdout) == 0 {
		return nil, fmt.Errorf("trivy sbom: empty output")
	}
	if !json.Valid(res.Stdout) {
		return nil, fmt.Errorf("trivy sbom: output is not valid JSON")
	}

	return &domain.SBOM{
		Format:  "cyclonedx",
		Content: res.Stdout,
	}, nil
}
