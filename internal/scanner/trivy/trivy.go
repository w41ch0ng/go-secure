// Package trivy runs Trivy and maps its JSON output to findings.
package trivy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner/executil"
)

// Options configures a Trivy scan.
// IncludeSecrets mirrors GO_SECURE_INCLUDE_SECRETS and toggles the secret scanner.
type Options struct {
	IncludeSecrets bool
}

type Scanner struct {
	bin  string
	opts Options
}

func New(bin string, opts Options) *Scanner {
	return &Scanner{bin: bin, opts: opts}
}

func (s *Scanner) Name() string { return "trivy" }

func (s *Scanner) Category() domain.Category { return domain.CategorySCA }

func (s *Scanner) Available() bool { return executil.CommandAvailable(s.bin) }

// Scan runs one trivy fs invocation.
// Findings may span SCA, config, and secret categories.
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

	scanners := []string{"vuln", "misconfig"}
	if s.opts.IncludeSecrets {
		scanners = append(scanners, "secret")
	}

	args := []string{
		"fs",
		"--format", "json",
		"--scanners", strings.Join(scanners, ","),
		"--quiet",
		target.Path,
	}
	res, err := executil.Run(ctx, s.bin, args...)
	if err != nil {
		return result, err
	}
	if res.ExitCode != 0 && !executil.FindingsExit(res.ExitCode) {
		return result, executil.CommandError("trivy", res)
	}

	findings, err := parseOutput(res.Stdout)
	if err != nil {
		return result, err
	}
	result.Findings = findings
	return result, nil
}

type trivyResponse struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Title            string `json:"Title"`
			Description      string `json:"Description"`
			Severity         string `json:"Severity"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID          string `json:"ID"`
			Title       string `json:"Title"`
			Description string `json:"Description"`
			Severity    string `json:"Severity"`
			PrimaryURL  string `json:"PrimaryURL"`
		} `json:"Misconfigurations"`
		Secrets []struct {
			RuleID   string `json:"RuleID"`
			Title    string `json:"Title"`
			Severity string `json:"Severity"`
			Target   string `json:"Target"`
			Code     struct {
				Lines []struct {
					Number int `json:"Number"`
				} `json:"Lines"`
			} `json:"Code"`
		} `json:"Secrets"`
	} `json:"Results"`
}

func parseOutput(data []byte) ([]domain.Finding, error) {
	var resp trivyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse trivy json: %w", err)
	}

	var findings []domain.Finding
	idx := 0

	for _, r := range resp.Results {
		for _, v := range r.Vulnerabilities {
			idx++
			refs := []string{}
			if v.PrimaryURL != "" {
				refs = append(refs, v.PrimaryURL)
			}
			findings = append(findings, domain.Finding{
				ID:           fmt.Sprintf("trivy-%d", idx),
				Title:        firstNonEmpty(v.Title, v.VulnerabilityID),
				Description:  v.Description,
				Severity:     domain.ParseSeverity(v.Severity),
				Category:     domain.CategorySCA,
				Scanner:      "trivy",
				RuleID:       v.VulnerabilityID,
				CVE:          v.VulnerabilityID,
				Package:      v.PkgName,
				Version:      v.InstalledVersion,
				FixedVersion: v.FixedVersion,
				File:         r.Target,
				References:   refs,
			})
		}

		for _, m := range r.Misconfigurations {
			idx++
			refs := []string{}
			if m.PrimaryURL != "" {
				refs = append(refs, m.PrimaryURL)
			}
			findings = append(findings, domain.Finding{
				ID:          fmt.Sprintf("trivy-%d", idx),
				Title:       firstNonEmpty(m.Title, m.ID),
				Description: m.Description,
				Severity:    domain.ParseSeverity(m.Severity),
				Category:    domain.CategoryConfig,
				Scanner:     "trivy",
				RuleID:      m.ID,
				File:        r.Target,
				References:  refs,
			})
		}

		for _, sec := range r.Secrets {
			idx++
			line := 0
			if len(sec.Code.Lines) > 0 {
				line = sec.Code.Lines[0].Number
			}
			findings = append(findings, domain.Finding{
				ID:          fmt.Sprintf("trivy-%d", idx),
				Title:       firstNonEmpty(sec.Title, sec.RuleID),
				Description: "Potential secret detected",
				Severity:    domain.ParseSeverity(sec.Severity),
				Category:    domain.CategorySecret,
				Scanner:     "trivy",
				RuleID:      sec.RuleID,
				File:        firstNonEmpty(sec.Target, r.Target),
				Line:        line,
			})
		}
	}

	return findings, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
