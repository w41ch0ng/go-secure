// Package config loads process settings from GO_SECURE_* environment variables.
package config

import (
	"os"
	"path/filepath"
	"time"
)

type Config struct {
	TargetPath     string
	ScanTimeout    time.Duration
	IncludeSecrets bool
	HistoryDB      string
}

// FromEnv loads settings from GO_SECURE_* environment variables.
func FromEnv() Config {
	target := os.Getenv("GO_SECURE_TARGET")
	if target == "" {
		target = "."
	}

	timeout := 10 * time.Minute
	if raw := os.Getenv("GO_SECURE_SCAN_TIMEOUT"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			timeout = d
		}
	}

	includeSecrets := os.Getenv("GO_SECURE_INCLUDE_SECRETS") != "false"

	return Config{
		TargetPath:     target,
		ScanTimeout:    timeout,
		IncludeSecrets: includeSecrets,
		HistoryDB:      historyDBPath(),
	}
}

// historyDBPath returns the history database path.
// The file lives outside the scanned repo so several projects share one database.
func historyDBPath() string {
	if p := os.Getenv("GO_SECURE_DB"); p != "" {
		return p
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "go-secure", "history.db")
	}
	return filepath.Join(os.TempDir(), "go-secure", "history.db")
}
