package tools

import (
	"sync"

	"github.com/w41ch0ng/go-secure/internal/ai"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/orchestrator"
	"github.com/w41ch0ng/go-secure/internal/scanner/sbom"
)

// shared state for MCP tool handlers; last scan held in memory for session.
type Deps struct {
	Orchestrator *orchestrator.Orchestrator
	Analyser     ai.Analyser
	SBOM         *sbom.Generator
	DefaultPath  string

	mu         sync.RWMutex
	lastReport *domain.ScanReport
	lastSBOM   *domain.SBOM
}

func (d *Deps) setReport(report *domain.ScanReport) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastReport = report
}

func (d *Deps) getReport() *domain.ScanReport {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastReport
}

func (d *Deps) setSBOM(doc *domain.SBOM) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastSBOM = doc
}
