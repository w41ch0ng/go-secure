package executil

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// holds stdout/stderr from finished command.
type RunResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

var allowedTools = map[string]struct{}{
	"semgrep": {}, "trivy": {}, "scorecard": {},
}

// executes scanner CLI, captures stdout/stderr.
func Run(ctx context.Context, name string, args ...string) (RunResult, error) {
	if _, ok := allowedTools[name]; !ok {
		return RunResult{}, fmt.Errorf("exec: disallowed tool %q", name)
	}
	resolved := Resolve(name)
	cmd := exec.CommandContext(ctx, resolved, args...)
	cmd.Env = commandEnv(resolved)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := RunResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, fmt.Errorf("exec %s: %w", name, err)
	}
	return res, nil
}

// reports whether exit code 1 means "issues found" (semgrep/trivy convention), not crash.
func FindingsExit(code int) bool {
	return code == 1
}

// formats failed scanner run from stderr.
func CommandError(tool string, res RunResult) error {
	msg := strings.TrimSpace(string(res.Stderr))
	if msg == "" {
		msg = fmt.Sprintf("exit code %d", res.ExitCode)
	}
	return fmt.Errorf("%s: %s", tool, msg)
}
