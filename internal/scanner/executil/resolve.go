package executil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Resolve locates a scanner executable on PATH, then in ~/.local/bin (the pipx default).
func Resolve(bin string) string {
	if path, ok := existingPath(bin); ok {
		return path
	}
	if p, err := exec.LookPath(bin); err == nil {
		return p
	}
	if p := localUserBin(bin); p != "" {
		return p
	}
	return bin
}

func existingPath(bin string) (string, bool) {
	if !strings.ContainsRune(bin, filepath.Separator) {
		return "", false
	}
	if info, err := os.Stat(bin); err == nil && !info.IsDir() {
		return bin, true
	}
	return "", false
}

func localUserBin(name string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	dir := filepath.Join(home, ".local", "bin")
	for _, candidate := range []string{
		filepath.Join(dir, name),
		filepath.Join(dir, name+".exe"),
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}
