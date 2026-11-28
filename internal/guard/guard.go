// Package guard is the security boundary. It parses SQL with the real
// PostgreSQL parser and rejects anything that is not a single read-only SELECT,
// enforces the table allowlist, and decides which output columns are PII and
// must be masked.
//
// Statement checking is a WHITELIST: only SelectStmt is permitted anywhere in
// the tree. Any other *Stmt node — including future/unknown ones and
// data-modifying CTEs — is rejected by default (fail closed). A small denylist
// of dangerous non-statement constructs (SELECT INTO, locking clauses) and
// dangerous functions completes the check.
package guard

import (
	"encoding/json"
	"fmt"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"github.com/kaif315/pg-mcp-server/internal/config"
)

// Result carries what the runtime needs after a query passes validation.
type Result struct {
	// MaskIndexes are 0-based output-column positions to mask (PII detected in
	// that top-level SELECT target's expression).
	MaskIndexes map[int]bool
	// MaskNames are output column names (lowercased) to mask — a name-based
	// fallback that survives aliasing and `SELECT *` expansion.
	MaskNames map[string]bool
}

// dangerousFuncs read the filesystem, reach the network, sleep, or affect other
// backends — disallowed even inside a SELECT.
var dangerousFuncs = map[string]bool{
	"pg_read_file": true, "pg_read_binary_file": true, "pg_ls_dir": true,
	"pg_stat_file": true, "pg_read_server_files": true, "lo_import": true,
	"lo_export": true, "lo_get": true, "lo_put": true, "dblink": true,
	"dblink_exec": true, "dblink_connect": true, "pg_sleep": true,
	"pg_sleep_for": true, "pg_sleep_until": true, "pg_terminate_backend": true,
	"pg_cancel_backend": true, "pg_reload_conf": true, "set_config": true,
	"pg_logical_emit_message": true, "pg_execute_server_program": true,
	"pg_current_logfile": true,
}

// Validate parses and vets sql, returning a Result or a user-facing error.
func Validate(cfg *config.Config, sql string) (*Result, error) {
	jsonTree, err := pg_query.ParseToJSON(sql)
	if err != nil {
		return nil, fmt.Errorf("could not parse SQL: %w", err)
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(jsonTree), &root); err != nil {
		return nil, fmt.Errorf("could not read parse tree: %w", err)
	}

	stmts, _ := root["stmts"].([]any)
	if len(stmts) == 0 {
		return nil, fmt.Errorf("no statement found")
	}
	if len(stmts) > 1 {
		return nil, fmt.Errorf("only a single statement is allowed (found %d)", len(stmts))
	}
	stmtWrap, _ := stmts[0].(map[string]any)
	stmtNode, _ := stmtWrap["stmt"].(map[string]any)
	sel, ok := stmtNode["SelectStmt"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("only read-only SELECT statements are allowed")
	}

	// CTE names are not physical tables; collect them so the table allowlist
	// does not reject references to them. (Real tables inside a CTE body are
	// still RangeVars and remain allowlist-checked.)
	cteNames := collectCTENames(stmtNode)

	// Whole-tree scan: whitelist statements, reject dangerous constructs/funcs,
	// enforce the table allowlist, count PII references.
	var scanErr error
	var totalPII int
	walk(stmtNode, func(node map[string]any) {
		if scanErr != nil {
			return
		}
		for key := range node {
			switch {
			case strings.HasSuffix(key, "Stmt") && key != "SelectStmt":
				// Whitelist: only SELECT is permitted, anywhere in the tree.
				// Also catches data-modifying CTEs (WITH ... AS (DELETE ...)).
				scanErr = fmt.Errorf("statement type %q is not permitted (read-only server allows SELECT only)", key)
			case key == "intoClause" || key == "IntoClause":
				// SELECT INTO creates a table (inlined field on SelectStmt).
				scanErr = fmt.Errorf("SELECT INTO is not permitted")
			case key == "LockingClause":
				// SELECT ... FOR UPDATE/SHARE takes row locks.
				scanErr = fmt.Errorf("locking clauses (FOR UPDATE / FOR SHARE) are not permitted")
			}
			if scanErr != nil {
				return
			}
		}
		if fc, ok := node["FuncCall"].(map[string]any); ok {
			if name := funcCallName(fc); dangerousFuncs[name] {
				scanErr = fmt.Errorf("function %q is not permitted", name)
				return
			}
		}
		if rv, ok := node["RangeVar"].(map[string]any); ok {
			schema, _ := rv["schemaname"].(string)
			name, _ := rv["relname"].(string)
			isCTE := schema == "" && cteNames[strings.ToLower(name)]
			if name != "" && !isCTE && !cfg.IsTableAllowed(schema, name) {
				scanErr = fmt.Errorf("table %q is not in the allowlist", tableLabel(schema, name))
				return
			}
		}
		if cr, ok := node["ColumnRef"].(map[string]any); ok {
			if qual, col, star := columnRefName(cr); !star && cfg.IsPIIColumn(qual, col) {
				totalPII++
			}
		}
	})
	if scanErr != nil {
		return nil, scanErr
	}

	// Output columns: which result positions/names to mask.
	res := &Result{MaskIndexes: map[int]bool{}, MaskNames: map[string]bool{}}
	targetList, _ := leftmostSelect(sel)["targetList"].([]any)
	var targetPII int
	for i, item := range targetList {
		rtWrap, _ := item.(map[string]any)
		rt, _ := rtWrap["ResTarget"].(map[string]any)
		if rt == nil {
			continue
		}
		var piiHere int
		walk(rt, func(node map[string]any) {
			if cr, ok := node["ColumnRef"].(map[string]any); ok {
				if qual, col, star := columnRefName(cr); !star && cfg.IsPIIColumn(qual, col) {
					piiHere++
				}
			}
		})
		if piiHere > 0 {
			targetPII += piiHere
			res.MaskIndexes[i] = true
			if name := resTargetOutputName(rt); name != "" {
				res.MaskNames[strings.ToLower(name)] = true
			}
		}
	}

	if totalPII > 0 && cfg.ColumnPolicyBlock() {
		return nil, fmt.Errorf("query references restricted (PII) columns; blocked by column policy")
	}
	if !cfg.ColumnPolicyBlock() && cfg.BlockPIIInFilters() && totalPII > targetPII {
		return nil, fmt.Errorf("restricted (PII) columns may not be used in WHERE/JOIN/ORDER/GROUP clauses")
	}
	return res, nil
}

// MaskColumns returns, per output column, whether it must be redacted: a column
// flagged by the validator (position or name), or whose returned name matches a
// bare PII rule (the `SELECT *` safety net).
func MaskColumns(cfg *config.Config, cols []string, r *Result) []bool {
	mask := make([]bool, len(cols))
	for i, name := range cols {
		lower := strings.ToLower(name)
		switch {
		case r != nil && r.MaskIndexes[i]:
			mask[i] = true
		case r != nil && r.MaskNames[lower]:
			mask[i] = true
		case cfg.IsBarePII(lower):
			mask[i] = true
		}
	}
	return mask
}
