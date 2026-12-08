package domain

import "time"

type ScanTarget struct {
	Path string
}

// outcome from one scanner, skipped means not run; error means run failed.
type ScannerResult struct {
	Scanner  string
	Category Category
	Findings []Finding
	SBOM     *SBOM
	Error    string
	Skipped  bool
	Reason   string
}

type ScanReport struct {
	// ID is the history row. Zero means the report has not been saved.
	ID          int64
	Target      ScanTarget
	StartedAt   time.Time
	FinishedAt  time.Time
	Results     []ScannerResult
	Findings    []Finding
	ScannerMeta map[string]string
}

// ScanSummary is one row in a history listing.
type ScanSummary struct {
	ID           int64
	TargetPath   string
	StartedAt    time.Time
	FinishedAt   time.Time
	FindingCount int
}

type SBOM struct {
	Format  string
	Content []byte
}

// merges successful scanner results into Findings, sorted by severity.
func (r *ScanReport) AggregateFindings() {
	var all []Finding
	for _, result := range r.Results {
		if result.Skipped || result.Error != "" {
			continue
		}
		all = append(all, result.Findings...)
	}
	SortFindings(all)
	r.Findings = all
}
