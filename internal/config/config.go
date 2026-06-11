package config

import (
	"os"
	"time"
)

type Config struct {
	TargetPath     string
	ScanTimeout    time.Duration
	IncludeSecrets bool
}

// loads settings from GO_SECURE_* environment variables.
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
	}
}
