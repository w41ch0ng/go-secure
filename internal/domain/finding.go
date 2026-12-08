// Package domain holds the scan model shared by scanners, the orchestrator, and reports.
package domain

import (
	"fmt"
	"sort"
	"strings"
)

type Category string

const (
	CategorySAST       Category = "sast"
	CategorySCA        Category = "sca"
	CategorySecret     Category = "secret"
	CategoryConfig     Category = "config"
	CategoryDependency Category = "dependency"
	CategoryScorecard  Category = "scorecard"
	CategorySBOM       Category = "sbom"
)

// Finding is a canonical security issue.
// Each scanner maps its native output into this shape.
type Finding struct {
	ID           string
	Title        string
	Description  string
	Severity     Severity
	Category     Category
	Scanner      string
	RuleID       string
	File         string
	Line         int
	CVE          string
	Package      string
	Version      string
	FixedVersion string
	References   []string
}

func (f Finding) Location() string {
	if f.File == "" {
		return ""
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return f.File
}

// SortFindings orders findings by severity descending, then category, then title.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return strings.ToLower(findings[i].Title) < strings.ToLower(findings[j].Title)
	})
}

func CountBySeverity(findings []Finding) map[Severity]int {
	counts := make(map[Severity]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}
