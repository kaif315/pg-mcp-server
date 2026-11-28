# pg-mcp-server

A **read-only, PII-masking** [MCP](https://modelcontextprotocol.io) server for
PostgreSQL. It lets Claude explore and query a database while guaranteeing (in
code) that it can only read, and that customer/PII columns are hidden.

## Project layout

```
pg-mcp-server/
├── main.go                    # wiring only: config → database → server
├── config.yaml                # structure + policy (committed; no secrets)
├── .env                       # values for the vars named in config.yaml (gitignored)
├── .env.example               # template
└── internal/
    ├── config/                # load config.yaml + .env, resolve env vars, build DSN
    │   ├── config.go
    │   └── helpers.go
    ├── guard/                 # SECURITY CORE: SELECT-only validation + PII decisions
    │   ├── guard.go           #   parse, reject non-reads, enforce allowlist
    │   └── ast.go             #   parse-tree walk helpers
    ├── database/              # pgxpool + read-only query execution + masking
    │   └── database.go
    └── server/                # MCP stdio JSON-RPC transport + tools
        ├── server.go
        ├── protocol.go
        └── tools.go
```

`guard` and `server` are the domain packages; `config` and `database` are plumbing.

## Config model

`config.yaml` holds the **structure**; each value under `database` / `server` is
the **name of an environment variable**. The real values live in `.env`.

```yaml
# config.yaml (committed)
database:
  host: DB_HOST          # ← the value is the env-var name
  port: DB_PORT
  username: DB_USERNAME
  password: DB_PASSWORD
  db: DB_NAME
  sslmode: DB_SSLMODE
```

```bash
# .env (gitignored) — supplies the values
DB_HOST=your-replica-host
DB_USERNAME=readonly_user
DB_PASSWORD=...
DB_NAME=app
```

The `rules` section of `config.yaml` (table allowlist, PII list, policies) is
literal and committed. Point `.env` at your **read replica** for a read-only
tool — that is itself a safety layer, since replicas are physically read-only.

## Safety model (defense in depth)

1. **Read-only, layer 1 — `internal/guard`.** Every statement is parsed with
   the actual PostgreSQL grammar (`pg_query_go` v6). Statement checking is a
   **whitelist**: only a single `SelectStmt` is permitted anywhere in the tree,
   so any other statement — including unknown/future types and data-modifying
   CTEs (`WITH x AS (DELETE ...)`) — is rejected by default (fail closed).
   `SELECT INTO`, locking clauses (`FOR UPDATE/SHARE`), multiple statements, and
   dangerous functions (`pg_read_file`, `dblink`, `pg_sleep`, …) are rejected.
   CTE names are exempted from the table allowlist (they are not real tables).
2. **Read-only, layer 2 — `internal/database`.** Every query runs inside
   `BEGIN … READ ONLY`, so Postgres itself rejects writes.
3. **PII masking.** Columns matching the `pii` rules are masked (`policy: mask`)
   or the query is rejected (`policy: block`). `block_in_filters` bars PII from
   `WHERE/JOIN/ORDER/GROUP`.
4. **Blast radius.** Table allowlist, row cap, statement timeout.

**Known masking limitation:** masking resolves PII by output position and name;
it cannot see through a column renamed inside a subquery
(`SELECT x FROM (SELECT email AS x FROM t) s`). Mitigate with a tight allowlist,
`block_in_filters: true`, or `columns.policy: block`.

## Build

Requires a C compiler — `pg_query_go` uses cgo (macOS Xcode CLT / Linux gcc).

```bash
go mod tidy                       # resolves deps + writes go.sum (needs network)
go build -o bin/pg-mcp-server .
```

## Configure & run

```bash
cp .env.example .env              # fill in DB_* (config.yaml is already set)
# edit config.yaml → rules.tables.allow to list the tables Claude may read
./bin/pg-mcp-server               # reads ./config.yaml and ./.env
```

## Register with Claude Code

Add to `.mcp.json` (or `claude mcp add`). The binary auto-finds `config.yaml`
and `.env` in its own directory, so point the env vars there if the cwd differs:

```json
{
  "mcpServers": {
    "postgres": {
      "command": "/absolute/path/to/pg-mcp-server/bin/pg-mcp-server",
      "env": {
        "PG_MCP_CONFIG": "/absolute/path/to/pg-mcp-server/config.yaml",
        "PG_MCP_ENV": "/absolute/path/to/pg-mcp-server/.env"
      }
    }
  }
}
```

Tools exposed: `list_tables`, `describe_table`, `run_query`.

## Quick manual test (without Claude)

```bash
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_query","arguments":{"sql":"SELECT 1 AS n"}}}' \
  | ./bin/pg-mcp-server
```

## Tests

`internal/guard` has a parser-only test suite (no live DB needed) that asserts
the read-only/PII boundary: writes, DDL, multi-statement and transaction-escape
attempts, data-modifying CTEs, `SELECT INTO`, locking clauses, dangerous
functions, off-allowlist tables, and PII-in-filters are all rejected; legitimate
SELECTs (incl. CTEs, UNION, joins) pass; and masking survives aliasing and
`SELECT *`.

```bash
go test ./internal/guard/ -v      # 43 checks
```
