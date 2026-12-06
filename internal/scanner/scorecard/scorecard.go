package scorecard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner/executil"
)

const maxCheckDetails = 8

type Scanner struct {
	bin string
}

func New(bin string) *Scanner {
	return &Scanner{bin: bin}
}

func (s *Scanner) Name() string { return "scorecard" }

func (s *Scanner) Category() domain.Category { return domain.CategoryScorecard }

func (s *Scanner) Available() bool { return executil.CommandAvailable(s.bin) }

// runs scorecard --local and maps checks below a full pass to findings.
// A low score still exits 0; a non-zero exit is a failed run.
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
		"--local", target.Path,
		"--format", "json",
		"--show-details",
	)
	if err != nil {
		return result, err
	}
	if res.ExitCode != 0 {
		return result, executil.CommandError("scorecard", res)
	}

	findings, err := parseOutput(res.Stdout)
	if err != nil {
		return result, err
	}
	result.Findings = findings
	return result, nil
}

type scorecardResponse struct {
	Checks []scorecardCheck `json:"checks"`
}

type scorecardCheck struct {
	Name          string    `json:"name"`
	Score         int       `json:"score"`
	Reason        string    `json:"reason"`
	Details       []string  `json:"details"`
	Documentation checkDocs `json:"documentation"`
}

type checkDocs struct {
	URL string `json:"url"`
}

func parseOutput(data []byte) ([]domain.Finding, error) {
	var resp scorecardResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse scorecard json: %w", err)
	}

	findings := make([]domain.Finding, 0, len(resp.Checks))
	n := 0
	for _, c := range resp.Checks {
		sev, ok := severityForScore(c.Score)
		if !ok {
			continue
		}
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		n++
		var refs []string
		if url := strings.TrimSpace(c.Documentation.URL); url != "" {
			refs = []string{url}
		}
		findings = append(findings, domain.Finding{
			ID:          fmt.Sprintf("scorecard-%d", n),
			Title:       name,
			Description: checkDescription(c.Reason, c.Details),
			Severity:    sev,
			Category:    domain.CategoryScorecard,
			Scanner:     "scorecard",
			RuleID:      name,
			References:  refs,
		})
	}
	return findings, nil
}

// maps a check score to severity. 10 is a full pass and is omitted.
// 0 is critical, 1-3 high, 4-6 medium, 7-9 low; a negative score is inconclusive.
func severityForScore(score int) (domain.Severity, bool) {
	switch {
	case score >= 10:
		return "", false
	case score < 0:
		return domain.SeverityInfo, true
	case score == 0:
		return domain.SeverityCritical, true
	case score <= 3:
		return domain.SeverityHigh, true
	case score <= 6:
		return domain.SeverityMedium, true
	default:
		return domain.SeverityLow, true
	}
}

func checkDescription(reason string, details []string) string {
	reason = strings.TrimSpace(reason)
	var kept []string
	omitted := 0
	for _, d := range details {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if len(kept) == maxCheckDetails {
			omitted++
			continue
		}
		kept = append(kept, d)
	}

	var b strings.Builder
	b.WriteString(reason)
	if len(kept) > 0 {
		if reason != "" {
			b.WriteString("\n\n")
		}
		b.WriteString(strings.Join(kept, "\n"))
		if omitted > 0 {
			fmt.Fprintf(&b, "\nand %d more details omitted", omitted)
		}
	}
	return b.String()
}
