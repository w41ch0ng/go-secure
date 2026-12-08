// Package executil runs external scanner binaries (Semgrep, Trivy, and Scorecard) as child processes.
//
// Resolve finds a tool on PATH or in ~/.local/bin (pipx).
// The child process gets that directory prepended to PATH.
// Exit code 1 from Trivy means findings were found.
package executil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CommandAvailable reports whether the scanner binary can be located.
func CommandAvailable(bin string) bool {
	resolved := Resolve(bin)
	if strings.ContainsRune(resolved, filepath.Separator) {
		info, err := os.Stat(resolved)
		return err == nil && !info.IsDir()
	}
	_, err := exec.LookPath(resolved)
	return err == nil
}
