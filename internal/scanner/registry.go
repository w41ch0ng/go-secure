package scanner

import (
	"github.com/w41ch0ng/go-secure/internal/scanner/deps"
	"github.com/w41ch0ng/go-secure/internal/scanner/scorecard"
	"github.com/w41ch0ng/go-secure/internal/scanner/semgrep"
	"github.com/w41ch0ng/go-secure/internal/scanner/trivy"
)

const (
	SemgrepCommand   = "semgrep"
	TrivyCommand     = "trivy"
	ScorecardCommand = "scorecard"
)

// Registry is the fixed set of scanners wired at startup.
type Registry struct {
	Scanners []Scanner
}

type Options struct {
	IncludeSecrets bool
}

func NewRegistry(opts Options) *Registry {
	return &Registry{
		Scanners: []Scanner{
			semgrep.New(SemgrepCommand),
			trivy.New(TrivyCommand, trivy.Options{IncludeSecrets: opts.IncludeSecrets}),
			scorecard.New(ScorecardCommand),
			deps.New(),
		},
	}
}

func (r *Registry) Status() map[string]bool {
	status := make(map[string]bool, len(r.Scanners))
	for _, s := range r.Scanners {
		status[s.Name()] = s.Available()
	}
	return status
}
