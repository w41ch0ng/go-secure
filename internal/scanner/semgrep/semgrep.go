// Package semgrep runs Semgrep and maps its JSON output to findings.
package semgrep

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner/executil"
)

type Scanner struct {
	bin string
}

func New(bin string) *Scanner {
	return &Scanner{bin: bin}
}

func (s *Scanner) Name() string { return "semgrep" }

func (s *Scanner) Category() domain.Category { return domain.CategorySAST }

func (s *Scanner) Available() bool { return executil.CommandAvailable(s.bin) }

// Scan runs semgrep scan --json and maps the results to findings.
func (s *Scanner) Scan(ctx context.Context, target domain.ScanTarget) (domain.ScannerResult, error) {
	result := domain.ScannerResult{
		Scanner:  s.Name(),
		Category: s.Category(),
	}
	if !s.Available() {
		result.Skipped = true
		result.Reason = fmt.Sprintf("%s not found on PATH", s.bin)
		return result, nil
	}

	res, err := executil.Run(ctx, s.bin,
		"scan",
		"--json",
		"--quiet",
		"--config", "auto",
		target.Path,
	)
	if err != nil {
		return result, err
	}
	if res.ExitCode != 0 && !executil.FindingsExit(res.ExitCode) {
		return result, executil.CommandError("semgrep", res)
	}

	findings, err := parseOutput(res.Stdout)
	if err != nil {
		return result, err
	}
	result.Findings = findings
	return result, nil
}

type flexStringList []string

func (f *flexStringList) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*f = nil
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*f = []string{s}
		return nil
	}
	var ss []string
	if err := json.Unmarshal(data, &ss); err != nil {
		return err
	}
	*f = ss
	return nil
}

type semgrepResponse struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Extra   struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Metadata struct {
				CWE    flexStringList `json:"cwe"`
				OWASP  flexStringList `json:"owasp"`
				Impact string         `json:"impact"`
			} `json:"metadata"`
		} `json:"extra"`
		Start struct {
			Line int `json:"line"`
		} `json:"start"`
	} `json:"results"`
}

func parseOutput(data []byte) ([]domain.Finding, error) {
	var resp semgrepResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse semgrep json: %w", err)
	}

	findings := make([]domain.Finding, 0, len(resp.Results))
	for i, r := range resp.Results {
		refs := append([]string{}, r.Extra.Metadata.CWE...)
		refs = append(refs, r.Extra.Metadata.OWASP...)

		findings = append(findings, domain.Finding{
			ID:          fmt.Sprintf("semgrep-%d", i+1),
			Title:       r.CheckID,
			Description: r.Extra.Message,
			Severity:    mapSemgrepSeverity(r.Extra.Severity, r.Extra.Metadata.Impact),
			Category:    domain.CategorySAST,
			Scanner:     "semgrep",
			RuleID:      r.CheckID,
			File:        r.Path,
			Line:        r.Start.Line,
			References:  refs,
		})
	}
	return findings, nil
}

// mapSemgrepSeverity uses rule impact metadata when Semgrep omits an explicit severity.
func mapSemgrepSeverity(severity, impact string) domain.Severity {
	if s := domain.ParseSeverity(severity); s != domain.SeverityUnknown {
		return s
	}
	return domain.ParseSeverity(impact)
}
