// Package database owns the PostgreSQL connection pool and executes validated
// queries inside a READ ONLY transaction, applying PII masking to results.
package database

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kaif315/pg-mcp-server/internal/config"
	"github.com/kaif315/pg-mcp-server/internal/guard"
)

type DB struct {
	pool *pgxpool.Pool
	cfg  *config.Config
}

func New(ctx context.Context, cfg *config.Config) (*DB, error) {
	pool, err := pgxpool.New(ctx, cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &DB{pool: pool, cfg: cfg}, nil
}

func (d *DB) Close() { d.pool.Close() }

// QueryResult is the JSON payload returned to the model.
type QueryResult struct {
	Columns       []string `json:"columns"`
	Rows          [][]any  `json:"rows"`
	RowCount      int      `json:"row_count"`
	Truncated     bool     `json:"truncated"`
	MaskedColumns []string `json:"masked_columns,omitempty"`
}

// RunQuery executes an already-validated SELECT inside a READ ONLY transaction
// with a statement timeout, caps the row count, and applies PII masking.
func (d *DB) RunQuery(ctx context.Context, sql string, v *guard.Result) (*QueryResult, error) {
	sql = strings.TrimRight(strings.TrimSpace(sql), ";")

	tx, err := d.pool.BeginTx(ctx, pgx.TxOptions{
		AccessMode: pgx.ReadOnly, // Postgres itself rejects writes here.
		IsoLevel:   pgx.ReadCommitted,
	})
	if err != nil {
		return nil, fmt.Errorf("begin read-only tx: %w", err)
	}
	defer tx.Rollback(ctx) // never commit; this is read-only.

	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", d.cfg.StatementTimeoutMs)); err != nil {
		return nil, fmt.Errorf("set timeout: %w", err)
	}

	// Wrap to enforce a hard row cap even if the user omitted LIMIT; fetch one
	// extra row to detect truncation. The newlines matter: a query ending in a
	// "-- trailing comment" must not swallow the closing paren.
	wrapped := fmt.Sprintf("SELECT * FROM (\n%s\n) AS _mcp_sub LIMIT %d", sql, d.cfg.MaxRows+1)
	rows, err := tx.Query(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	cols := make([]string, len(fields))
	for i, f := range fields {
		cols[i] = string(f.Name)
	}
	maskCol := guard.MaskColumns(d.cfg, cols, v)

	out := &QueryResult{Columns: cols}
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, fmt.Errorf("read row: %w", err)
		}
		if len(out.Rows) >= d.cfg.MaxRows {
			out.Truncated = true
			break
		}
		for i := range vals {
			if maskCol[i] {
				vals[i] = d.cfg.MaskValue()
			}
		}
		out.Rows = append(out.Rows, vals)
	}
	if err := rows.Err(); err != nil && !out.Truncated {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}
	out.RowCount = len(out.Rows)
	for i, m := range maskCol {
		if m {
			out.MaskedColumns = append(out.MaskedColumns, cols[i])
		}
	}
	return out, nil
}

// ListTables returns allowlisted base tables/views.
func (d *DB) ListTables(ctx context.Context) ([]string, error) {
	rows, err := d.pool.Query(ctx, `
		SELECT table_schema, table_name
		FROM information_schema.tables
		WHERE table_type IN ('BASE TABLE','VIEW')
		  AND table_schema NOT IN ('pg_catalog','information_schema','pg_toast')
		ORDER BY table_schema, table_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var schema, name string
		if err := rows.Scan(&schema, &name); err != nil {
			return nil, err
		}
		if d.cfg.IsTableAllowed(schema, name) {
			out = append(out, label(schema, name))
		}
	}
	return out, rows.Err()
}

// DescribeColumn is one row of a describe_table result.
type DescribeColumn struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	PII      bool   `json:"pii_masked"`
}

// DescribeTable returns column metadata for an allowlisted table, flagging
// which columns would be masked in query results.
func (d *DB) DescribeTable(ctx context.Context, schema, name string) ([]DescribeColumn, error) {
	if schema == "" {
		schema = "public"
	}
	if !d.cfg.IsTableAllowed(schema, name) {
		return nil, fmt.Errorf("table %q is not in the allowlist", label(schema, name))
	}
	rows, err := d.pool.Query(ctx, `
		SELECT column_name, data_type, is_nullable
		FROM information_schema.columns
		WHERE table_schema = $1 AND table_name = $2
		ORDER BY ordinal_position`, schema, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DescribeColumn
	for rows.Next() {
		var col, typ, nullable string
		if err := rows.Scan(&col, &typ, &nullable); err != nil {
			return nil, err
		}
		out = append(out, DescribeColumn{
			Name:     col,
			Type:     typ,
			Nullable: nullable == "YES",
			PII:      d.cfg.IsPIIColumn(name, col) || d.cfg.IsPIIColumn("", col),
		})
	}
	return out, rows.Err()
}

func label(schema, name string) string {
	if schema != "" {
		return schema + "." + name
	}
	return name
}
