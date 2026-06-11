// go-secure is the CLI entrypoint for local scans and CI.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/w41ch0ng/go-secure/internal/config"
	"github.com/w41ch0ng/go-secure/internal/domain"
	"github.com/w41ch0ng/go-secure/internal/orchestrator"
	"github.com/w41ch0ng/go-secure/internal/report"
	"github.com/w41ch0ng/go-secure/internal/scanner"
	"github.com/w41ch0ng/go-secure/internal/scanner/sbom"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "status":
		runStatus()
	case "sbom":
		runSBOM(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func runScan(args []string) {
	path := "."
	if len(args) > 0 {
		path = args[0]
	}

	cfg := config.FromEnv()
	if path == "." && cfg.TargetPath != "" {
		path = cfg.TargetPath
	}

	reg := scanner.NewRegistry(scanner.Options{IncludeSecrets: cfg.IncludeSecrets})
	orch := orchestrator.New(reg, cfg.ScanTimeout)

	scanReport, err := orch.Scan(context.Background(), domain.ScanTarget{Path: path})
	if err != nil {
		log.Fatalf("scan: %v", err)
	}

	fmt.Print(report.Summary(scanReport))
}

func runStatus() {
	cfg := config.FromEnv()
	reg := scanner.NewRegistry(scanner.Options{IncludeSecrets: cfg.IncludeSecrets})
	fmt.Print(report.ScannerStatus(reg.Status()))
}

func runSBOM(args []string) {
	path := "."
	outPath := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" && i+1 < len(args) {
			outPath = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			path = args[i]
		}
	}

	cfg := config.FromEnv()
	if path == "." && cfg.TargetPath != "" {
		path = cfg.TargetPath
	}

	gen := sbom.New(scanner.TrivyCommand)
	if !gen.Available() {
		log.Fatal("trivy not found on PATH")
	}

	doc, err := gen.Generate(context.Background(), domain.ScanTarget{Path: path})
	if err != nil {
		log.Fatalf("sbom: %v", err)
	}

	if outPath == "" {
		fmt.Print(string(doc.Content))
		return
	}
	if err := os.WriteFile(outPath, doc.Content, 0o644); err != nil {
		log.Fatalf("write sbom: %v", err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes, format %s)\n", outPath, len(doc.Content), doc.Format)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage (CLI — for MCP/agent use, run go-secure-mcp instead):\n")
	fmt.Fprintf(os.Stderr, "  go-secure scan [path]        Run security scanners\n")
	fmt.Fprintf(os.Stderr, "  go-secure status             Check scanner availability\n")
	fmt.Fprintf(os.Stderr, "  go-secure sbom [path] [-o f] Generate CycloneDX SBOM (requires Trivy)\n")
}
