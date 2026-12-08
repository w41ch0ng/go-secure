// Package orchestrator runs registered scanners and merges their output into one report.
package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/scanner"
)

// Orchestrator runs registered scanners sequentially and merges their output into one report.
type Orchestrator struct {
	registry *scanner.Registry
	timeout  time.Duration
}

func New(registry *scanner.Registry, timeout time.Duration) *Orchestrator {
	return &Orchestrator{registry: registry, timeout: timeout}
}

// Scan applies a per-run timeout.
// Individual scanner failures are recorded and are not fatal.
func (o *Orchestrator) Scan(ctx context.Context, target domain.ScanTarget) (*domain.ScanReport, error) {
	if target.Path == "" {
		return nil, fmt.Errorf("scan target path is required")
	}

	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	report := &domain.ScanReport{
		Target:      target,
		StartedAt:   time.Now().UTC(),
		ScannerMeta: make(map[string]string),
	}

	for _, s := range o.registry.Scanners {
		result, err := s.Scan(ctx, target)
		if err != nil {
			result = domain.ScannerResult{
				Scanner:  s.Name(),
				Category: s.Category(),
				Error:    err.Error(),
			}
		}
		if result.Skipped {
			report.ScannerMeta[s.Name()] = "skipped: " + result.Reason
		} else if result.Error != "" {
			report.ScannerMeta[s.Name()] = "error: " + result.Error
		} else {
			report.ScannerMeta[s.Name()] = fmt.Sprintf("ok (%d findings)", len(result.Findings))
		}
		report.Results = append(report.Results, result)
	}

	report.FinishedAt = time.Now().UTC()
	report.AggregateFindings()
	return report, nil
}

func (o *Orchestrator) ScannerStatus() map[string]bool {
	return o.registry.Status()
}
