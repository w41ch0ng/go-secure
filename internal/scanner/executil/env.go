package executil

import (
	"os"
	"path/filepath"
	"strings"
)

// commandEnv returns the environment for a scanner child process.
// It prepends the binary's directory to PATH so companion executables in the same folder are found.
func commandEnv(bin string) []string {
	dir := binDir(bin)
	if dir == "" {
		return os.Environ()
	}
	prefix := dir + string(os.PathListSeparator)
	env := os.Environ()
	for i, e := range env {
		if len(e) > 5 && strings.EqualFold(e[:5], "PATH=") {
			env[i] = "PATH=" + prefix + e[5:]
			return env
		}
	}
	return append(env, "PATH="+prefix)
}

func binDir(bin string) string {
	if strings.ContainsRune(bin, filepath.Separator) {
		return filepath.Dir(bin)
	}
	return ""
}
