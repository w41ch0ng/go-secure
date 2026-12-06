// 'executil' package runs external scanner binaries (semgrep, trivy, scorecard) as child processes.
//
// Resolve finds tools on PATH or in ~/.local/bin (pipx). commandEnv prepends
// binary directory to PATH for child processes. Exit code 1 from Trivy means findings found.
package executil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// reports whether scanner binary can be located.
func CommandAvailable(bin string) bool {
	resolved := Resolve(bin)
	if strings.ContainsRune(resolved, filepath.Separator) {
		info, err := os.Stat(resolved)
		return err == nil && !info.IsDir()
	}
	_, err := exec.LookPath(resolved)
	return err == nil
}
