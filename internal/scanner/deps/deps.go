// Package deps lists the modules required by a go.mod file.
package deps

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return "deps" }

func (s *Scanner) Category() domain.Category { return domain.CategoryDependency }

func (s *Scanner) Available() bool { return true }

// Scan lists go.mod requirements as info-level findings.
// It skips the directory when no go.mod is present and does not look up CVEs.
func (s *Scanner) Scan(ctx context.Context, target domain.ScanTarget) (domain.ScannerResult, error) {
	_ = ctx
	result := domain.ScannerResult{
		Scanner:  s.Name(),
		Category: s.Category(),
	}

	modPath := filepath.Join(target.Path, "go.mod")
	data, err := os.ReadFile(modPath)
	if err != nil {
		if os.IsNotExist(err) {
			result.Skipped = true
			result.Reason = "no go.mod found"
			return result, nil
		}
		return result, fmt.Errorf("read go.mod: %w", err)
	}

	findings, err := parseGoMod(string(data))
	if err != nil {
		return result, err
	}
	result.Findings = findings
	return result, nil
}

func parseGoMod(content string) ([]domain.Finding, error) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	inRequire := false
	var findings []domain.Finding
	idx := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") && !inRequire {
			if f := moduleFinding(line[len("require "):], &idx); f != nil {
				findings = append(findings, *f)
			}
			continue
		}
		if inRequire {
			if f := moduleFinding(line, &idx); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse go.mod: %w", err)
	}
	return findings, nil
}

func moduleFinding(line string, idx *int) *domain.Finding {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil
	}
	mod := fields[0]
	version := fields[1]
	if strings.HasSuffix(version, "// indirect") {
		version = strings.TrimSuffix(version, "//")
		version = strings.TrimSpace(version)
	}

	*idx++
	return &domain.Finding{
		ID:          fmt.Sprintf("deps-%d", *idx),
		Title:       mod,
		Description: "Go module dependency (inventory only; run Trivy for vulnerability data)",
		Severity:    domain.SeverityInfo,
		Category:    domain.CategoryDependency,
		Scanner:     "deps",
		Package:     mod,
		Version:     version,
		File:        "go.mod",
	}
}
