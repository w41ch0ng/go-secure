// Package ai provides optional narrative helpers for the MCP explain and remediate tools.
// In agent workflows the host LLM interprets findings from list_findings.
// Heuristic is the fallback for thin or offline hosts.
package ai

import (
	"fmt"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/domain"
)

func formatFindingContext(f domain.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "- **ID:** `%s`\n", f.ID)
	fmt.Fprintf(&b, "- **Scanner:** %s\n", f.Scanner)
	fmt.Fprintf(&b, "- **Category:** %s\n", f.Category)
	if f.RuleID != "" {
		fmt.Fprintf(&b, "- **Rule:** %s\n", f.RuleID)
	}
	if loc := f.Location(); loc != "" {
		fmt.Fprintf(&b, "- **Location:** `%s`\n", loc)
	}
	return b.String()
}

func explainByCategory(f domain.Finding) string {
	switch f.Category {
	case domain.CategorySAST:
		return explainSAST(f)
	case domain.CategorySCA:
		return "A known vulnerability was found in a dependency. Check whether the vulnerable code path is reachable in your application — a CVE in a library you never call is lower risk than one in your HTTP stack.\n"
	case domain.CategorySecret:
		return "A value resembling a secret was detected. If this is real credentials in source control, treat it as a live incident: rotate the secret, remove it from git history if exposed, and move to a secrets manager or environment variables.\n"
	case domain.CategoryConfig:
		return "Infrastructure or application configuration may weaken your security posture. Compare against your baseline hardening policy and the scanner's reference documentation.\n"
	case domain.CategoryDependency:
		return "This is a dependency inventory entry, not a confirmed vulnerability. Use Trivy results (if available) for CVE data on the same packages.\n"
	case domain.CategoryScorecard:
		return "OpenSSF Scorecard scored this repository control below a full pass (10). The score reflects project hygiene: review, branch protection, pinning, and signing. An informational result means the check did not run, often because the checkout has no GitHub remote or the API rate limit was hit.\n"
	default:
		return "Review this finding in context of your deployment and threat model.\n"
	}
}

func explainSAST(f domain.Finding) string {
	switch {
	case strings.Contains(f.RuleID, "dangerous-exec-command"):
		return "Semgrep flagged dynamic use of `exec.Command`. In Go, arguments are passed without a shell, so classic shell injection is unlikely. " +
			"The real questions are: who controls the binary path and scan target, and is that trust boundary acceptable for your deployment?\n"
	case strings.Contains(f.RuleID, "invalid-usage-of-modified-variable"):
		return "Static analysis detected a pattern where a variable may be modified after an error and then reused. " +
			"This can produce inconsistent state or panics if the partial value is assumed valid.\n"
	default:
		return "Static analysis flagged a pattern that may introduce a security risk. Review the matched code path and confirm whether untrusted input can reach it.\n"
	}
}

func remediateByCategory(f domain.Finding) string {
	switch f.Category {
	case domain.CategorySCA:
		if f.FixedVersion != "" {
			return fmt.Sprintf("Upgrade **%s** to **%s** or later, then re-run `scan_repository`.", f.Package, f.FixedVersion)
		}
		return fmt.Sprintf("Upgrade **%s** to a patched release and re-run `scan_repository`.", f.Package)
	case domain.CategorySecret:
		return "Remove the secret from the repository, rotate the credential, and use environment variables or a secrets manager. Add a pre-commit secret scanner to prevent recurrence."
	case domain.CategorySAST:
		return remediateSAST(f)
	case domain.CategoryConfig:
		return "Apply the recommended secure configuration from the scanner reference and verify in a staging environment before production."
	case domain.CategoryDependency:
		return "No action required for inventory-only entries. Run Trivy (or `scan_repository` with Trivy on PATH) to check these dependencies for known CVEs."
	case domain.CategoryScorecard:
		if f.Severity == domain.SeverityInfo {
			return "This check did not produce a score. Point Scorecard at a git checkout and set `GITHUB_AUTH_TOKEN` (or `GITHUB_TOKEN`) so GitHub API checks can run, then re-run `scan_repository`."
		}
		return "Follow this check's Scorecard documentation to raise the score to 10, then re-run `scan_repository`."
	default:
		return "Investigate the finding and apply the least-privilege fix appropriate to your environment."
	}
}

func remediateSAST(f domain.Finding) string {
	switch {
	case strings.Contains(f.RuleID, "dangerous-exec-command"):
		return "Document that scan paths are operator-controlled. Optionally validate `target.Path` is an existing directory before scanning."
	case strings.Contains(f.RuleID, "invalid-usage-of-modified-variable"):
		return "On scanner error, construct a fresh `ScannerResult` instead of mutating the value returned alongside `err`."
	default:
		return "Refactor the flagged code to eliminate the unsafe pattern, or add explicit validation/sanitisation with tests."
	}
}
