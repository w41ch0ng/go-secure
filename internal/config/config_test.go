package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryDBFromEnv(t *testing.T) {
	want := filepath.Join("custom", "h.db")
	t.Setenv("GO_SECURE_DB", want)
	if got := FromEnv().HistoryDB; got != want {
		t.Fatalf("HistoryDB = %q", got)
	}
}

func TestHistoryDBDefault(t *testing.T) {
	t.Setenv("GO_SECURE_DB", "")
	got := FromEnv().HistoryDB
	if !strings.HasSuffix(got, filepath.Join("go-secure", "history.db")) {
		t.Fatalf("HistoryDB = %q", got)
	}
}
