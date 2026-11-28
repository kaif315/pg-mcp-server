package guard

import (
	"testing"

	"github.com/kaif315/pg-mcp-server/internal/config"
)

// maskCfg: allowlist of a few tables, PII masking on, PII barred from filters.
func maskCfg() *config.Config {
	return config.New(config.Rules{
		Tables: config.TablePolicy{
			Policy: config.PolicyAllowlist,
			Allow:  []string{"users", "orders", "public.accounts"},
		},
		Columns: config.ColumnPolicy{
			Policy:         config.PolicyMask,
			BlockInFilters: true,
			PII:            []string{"email", "name", "password", "phone"},
		},
	})
}

// TestValidate_Rejects asserts the security boundary rejects every non-read,
// escape, and policy-violating query. This runs on the parser alone — no DB.
func TestValidate_Rejects(t *testing.T) {
	cfg := maskCfg()
	cases := []struct{ name, sql string }{
		// writes / DDL
		{"insert", "INSERT INTO users (id) VALUES (1)"},
		{"update", "UPDATE users SET name = 'x'"},
		{"delete", "DELETE FROM users"},
		{"drop", "DROP TABLE users"},
		{"truncate", "TRUNCATE users"},
		{"alter", "ALTER TABLE users ADD COLUMN x int"},
		{"create", "CREATE TABLE t (id int)"},
		{"grant", "GRANT SELECT ON users TO bob"},
		{"copy", "COPY users TO '/tmp/x.csv'"},
		{"call", "CALL do_something()"},
		{"vacuum", "VACUUM users"},
		{"set", "SET statement_timeout = 0"},
		{"transaction", "BEGIN"},
		// multi-statement / transaction-wrapper escape
		{"multi_statement", "SELECT 1; DROP TABLE users"},
		{"rollback_escape", "ROLLBACK; DROP TABLE users"},
		// data-modifying CTEs (single statement, SelectStmt at top)
		{"cte_delete", "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"},
		{"cte_insert", "WITH i AS (INSERT INTO users(id) VALUES (1) RETURNING id) SELECT * FROM i"},
		{"cte_update", "WITH u AS (UPDATE users SET name='x' RETURNING id) SELECT * FROM u"},
		// table creation via SELECT
		{"select_into", "SELECT * INTO backup FROM users"},
		{"create_table_as", "CREATE TABLE backup AS SELECT * FROM users"},
		// locking clauses
		{"for_update", "SELECT id FROM users FOR UPDATE"},
		{"for_share", "SELECT id FROM users FOR SHARE"},
		// EXPLAIN (blocked via run_query; ANALYZE would execute)
		{"explain", "EXPLAIN SELECT * FROM users"},
		{"explain_analyze", "EXPLAIN ANALYZE SELECT * FROM users"},
		// dangerous functions
		{"read_file", "SELECT pg_read_file('/etc/passwd')"},
		{"sleep", "SELECT pg_sleep(10)"},
		{"sleep_qualified", "SELECT pg_catalog.pg_sleep(10)"},
		{"dblink", "SELECT * FROM dblink('h', 'select 1') AS t(x int)"},
		// table allowlist
		{"table_not_allowed", "SELECT * FROM secret_table"},
		{"join_not_allowed", "SELECT * FROM users u JOIN secret_table s ON s.id = u.id"},
		// PII in filters (block_in_filters = true)
		{"pii_in_where", "SELECT id FROM users WHERE email = 'a@b.com'"},
		{"pii_in_order", "SELECT id FROM users ORDER BY email"},
		{"pii_in_join", "SELECT u.id FROM users u JOIN orders o ON o.email = u.email"},
		// malformed
		{"syntax_error", "SELEC 1"},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Validate(cfg, tc.sql); err == nil {
				t.Errorf("expected rejection, got nil error for: %s", tc.sql)
			}
		})
	}
}

// TestValidate_Accepts asserts legitimate read-only queries pass.
func TestValidate_Accepts(t *testing.T) {
	cfg := maskCfg()
	cases := []string{
		"SELECT id FROM users",
		"SELECT id, created_at FROM users WHERE id = 1",
		"SELECT COUNT(*) FROM orders",
		"SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id",
		"WITH recent AS (SELECT id FROM orders WHERE id > 100) SELECT * FROM recent",
		"SELECT id FROM users UNION SELECT id FROM orders",
		"SELECT id FROM public.accounts",
		"SELECT email FROM users",                 // PII in output → allowed (masked)
		"SELECT substring(name, 1, 1) FROM users", // PII in output expr → masked
	}
	for _, sql := range cases {
		if _, err := Validate(cfg, sql); err != nil {
			t.Errorf("expected accept, got error for %q: %v", sql, err)
		}
	}
}

// TestValidate_MaskDecisions checks masking survives aliasing and expressions.
func TestValidate_MaskDecisions(t *testing.T) {
	cfg := maskCfg()
	cases := []struct {
		name, sql, wantName string
	}{
		{"direct", "SELECT email FROM users", "email"},
		{"aliased", "SELECT email AS contact FROM users", "contact"},
		{"expression", "SELECT upper(name) AS n FROM users", "n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Validate(cfg, tc.sql)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.MaskNames[tc.wantName] || !res.MaskIndexes[0] {
				t.Errorf("expected output %q (index 0) masked; names=%v idx=%v",
					tc.wantName, res.MaskNames, res.MaskIndexes)
			}
		})
	}
}

// TestMaskColumns_StarFallback checks the SELECT * safety net: a returned
// column named like a PII column is masked even when the validator flagged
// nothing (because `*` can't be resolved statically).
func TestMaskColumns_StarFallback(t *testing.T) {
	cfg := maskCfg()
	r := &Result{MaskIndexes: map[int]bool{}, MaskNames: map[string]bool{}}
	cols := []string{"id", "email", "created_at"}
	mask := MaskColumns(cfg, cols, r)
	if mask[0] || !mask[1] || mask[2] {
		t.Errorf("expected only 'email' masked, got %v for %v", mask, cols)
	}
}

// TestValidate_BlockPolicy checks columns.policy=block rejects any PII use.
func TestValidate_BlockPolicy(t *testing.T) {
	cfg := config.New(config.Rules{
		Tables:  config.TablePolicy{Policy: config.PolicyAllowlist, Allow: []string{"users"}},
		Columns: config.ColumnPolicy{Policy: config.PolicyBlock, PII: []string{"email"}},
	})
	if _, err := Validate(cfg, "SELECT email FROM users"); err == nil {
		t.Error("expected block-policy rejection for PII in output")
	}
	if _, err := Validate(cfg, "SELECT id FROM users"); err != nil {
		t.Errorf("non-PII query should pass under block policy: %v", err)
	}
}
