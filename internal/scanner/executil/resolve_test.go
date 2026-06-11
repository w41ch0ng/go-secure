package executil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveLocalUserBin(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	dir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const name = "go-secure-scanner-probe"
	bin := filepath.Join(dir, name)
	if err := os.WriteFile(bin, []byte{}, 0o755); err != nil {
		t.Fatal(err)
	}

	got := Resolve(name)
	if got != bin {
		t.Fatalf("Resolve(%s) = %q, want %q", name, got, bin)
	}
}
