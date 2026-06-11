package scanner

import (
	"context"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

// adapter contract for external or built-in security scanner.
// unavailable scanners return Skipped results rather than aborting pipeline.
type Scanner interface {
	Name() string
	Category() domain.Category
	Available() bool
	Scan(ctx context.Context, target domain.ScanTarget) (domain.ScannerResult, error)
}
