package domain

import "strings"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	SeverityUnknown  Severity = "unknown"
)

var severityRank = map[Severity]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
	SeverityUnknown:  0,
}

// ParseSeverity maps vendor-specific labels, such as "ERROR" and "WARNING", onto the fixed severity scale.
func ParseSeverity(raw string) Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit":
		return SeverityCritical
	case "high", "error":
		return SeverityHigh
	case "medium", "moderate", "warn", "warning":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info", "informational", "note":
		return SeverityInfo
	default:
		return SeverityUnknown
	}
}

func (s Severity) Rank() int {
	if rank, ok := severityRank[s]; ok {
		return rank
	}
	return 0
}

func (s Severity) AtLeast(min Severity) bool {
	return s.Rank() >= min.Rank()
}
