// Package scanner defines the scanner adapter and the set of scanners wired at startup.
package scanner

import (
	"context"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

// Scanner is the adapter contract for an external or built-in security scanner.
// An unavailable scanner returns a Skipped result rather than aborting the pipeline.
type Scanner interface {
	Name() string
	Category() domain.Category
	Available() bool
	Scan(ctx context.Context, target domain.ScanTarget) (domain.ScannerResult, error)
}
