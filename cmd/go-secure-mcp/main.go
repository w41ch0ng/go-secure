// go-secure-mcp is the primary entrypoint: MCP server for LLM agent hosts (stdio).
package main

import (
	"context"
	"log"

	"github.com/w41ch0ng/go-secure/internal/config"
	"github.com/w41ch0ng/go-secure/internal/server"
)

func main() {
	ctx := context.Background()
	cfg := config.FromEnv()

	srv := server.New(server.Config{App: cfg})
	if err := server.Run(ctx, srv); err != nil {
		log.Fatalf("server: %v", err)
	}
}
