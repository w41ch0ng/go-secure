package executil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandEnvPrependsBinDir(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "semgrep")
	if err := os.WriteFile(bin, []byte{}, 0o755); err != nil {
		t.Fatal(err)
	}

	env := commandEnv(bin)
	var pathVal string
	for _, e := range env {
		if len(e) > 5 && strings.EqualFold(e[:5], "PATH=") {
			pathVal = e[5:]
			break
		}
	}
	if pathVal == "" {
		t.Fatal("PATH not set in env")
	}
	if !strings.HasPrefix(pathVal, dir+string(os.PathListSeparator)) {
		t.Fatalf("PATH = %q, want prefix %q", pathVal, dir)
	}
}
