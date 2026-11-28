// Command pg-mcp-server is a read-only, PII-masking MCP server for PostgreSQL.
// It speaks MCP over stdio and enforces, in code: SELECT-only access (via the
// real PostgreSQL parser), read-only transactions, PII masking, a table
// allowlist, a row cap, and a statement timeout. See internal/ for the pieces.
package main

import (
	"context"
	"log"
	"os"

	"github.com/kaif315/pg-mcp-server/internal/config"
	"github.com/kaif315/pg-mcp-server/internal/database"
	"github.com/kaif315/pg-mcp-server/internal/server"
)

func main() {
	log.SetOutput(os.Stderr) // stdout is reserved for the JSON-RPC channel.
	log.SetFlags(0)

	cfg, err := config.Load(os.Getenv("PG_MCP_CONFIG"), os.Getenv("PG_MCP_ENV"))
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx := context.Background()
	db, err := database.New(ctx, cfg)
	if err != nil {
		log.Fatalf("database error: %v", err)
	}
	defer db.Close()

	log.Printf("pg-mcp-readonly ready (tables=%s, columns=%s)",
		cfg.Rules.Tables.Policy, cfg.Rules.Columns.Policy)
	server.New(cfg, db).Serve(ctx, os.Stdin, os.Stdout)
}
