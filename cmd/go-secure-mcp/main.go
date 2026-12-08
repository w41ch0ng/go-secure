// Go-secure-mcp is the primary entrypoint: an MCP server for LLM agent hosts over stdio.
package main

import (
	"context"
	"log"

	"github.com/w41ch0ng/go-secure/internal/config"
	"github.com/w41ch0ng/go-secure/internal/history"
	"github.com/w41ch0ng/go-secure/internal/server"
	"github.com/w41ch0ng/go-secure/internal/tools"
)

func main() {
	ctx := context.Background()
	cfg := config.FromEnv()
	var hist tools.ScanHistory
	store, err := history.Open(cfg.HistoryDB)
	if err != nil {
		log.Printf("history disabled: %v", err)
	} else {
		defer store.Close()
		hist = store
	}

	srv := server.New(server.Config{App: cfg, History: hist})
	if err := server.Run(ctx, srv); err != nil {
		log.Fatalf("server: %v", err)
	}
}
