package domain

import "testing"

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want Severity
	}{
		{"CRITICAL", SeverityCritical},
		{"high", SeverityHigh},
		{"warning", SeverityMedium},
		{"low", SeverityLow},
		{"note", SeverityInfo},
		{"", SeverityUnknown},
	}
	for _, tc := range tests {
		if got := ParseSeverity(tc.in); got != tc.want {
			t.Errorf("ParseSeverity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSeverityAtLeast(t *testing.T) {
	if !SeverityHigh.AtLeast(SeverityMedium) {
		t.Fatal("high should be at least medium")
	}
	if SeverityLow.AtLeast(SeverityHigh) {
		t.Fatal("low should not be at least high")
	}
}
