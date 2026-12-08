package tools

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/w41ch0ng/go-secure/internal/ai"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/orchestrator"
	"github.com/w41ch0ng/go-secure/internal/scanner/sbom"
)

// ScanHistory persists finished scans and reads them back.
type ScanHistory interface {
	Save(ctx context.Context, report *domain.ScanReport) (int64, error)
	Latest(ctx context.Context) (*domain.ScanReport, error)
	List(ctx context.Context, limit int) ([]domain.ScanSummary, error)
}

// Deps is shared state for MCP tool handlers.
// The newest scan is kept in memory and reloaded from history when memory is empty.
type Deps struct {
	Orchestrator *orchestrator.Orchestrator
	Analyser     ai.Analyser
	SBOM         *sbom.Generator
	History      ScanHistory
	DefaultPath  string

	mu         sync.RWMutex
	lastReport *domain.ScanReport
	lastSBOM   *domain.SBOM
}

var errNoScan = errors.New("No scan results yet. Run scan_repository first.")

func (d *Deps) setReport(report *domain.ScanReport) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastReport = report
}

// report returns the in-memory scan, or the newest history row when memory is empty.
func (d *Deps) report(ctx context.Context) (*domain.ScanReport, error) {
	d.mu.RLock()
	if d.lastReport != nil {
		report := d.lastReport
		d.mu.RUnlock()
		return report, nil
	}
	d.mu.RUnlock()

	if d.History == nil {
		return nil, nil
	}
	loaded, err := d.History.Latest(ctx)
	if err != nil || loaded == nil {
		return nil, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lastReport == nil {
		d.lastReport = loaded
	}
	return d.lastReport, nil
}

func (d *Deps) requireReport(ctx context.Context) (*domain.ScanReport, error) {
	report, err := d.report(ctx)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	if report == nil {
		return nil, errNoScan
	}
	return report, nil
}

func (d *Deps) setSBOM(doc *domain.SBOM) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastSBOM = doc
}
