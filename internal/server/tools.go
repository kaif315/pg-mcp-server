package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/kaif315/pg-mcp-server/internal/guard"
)

// toolDefs is the tools/list payload.
func toolDefs() []any {
	return []any{
		map[string]any{
			"name":        "run_query",
			"description": "Run a read-only SQL SELECT against the PostgreSQL database. Only a single SELECT statement is allowed; writes, DDL, and multiple statements are rejected. Restricted (PII) columns are automatically masked. Results are capped and executed with a timeout.",
			"inputSchema": objSchema(map[string]any{
				"sql": strProp("A single read-only SQL SELECT statement."),
			}, "sql"),
		},
		map[string]any{
			"name":        "list_tables",
			"description": "List the tables and views that are readable through this server (the allowlist).",
			"inputSchema": objSchema(map[string]any{}),
		},
		map[string]any{
			"name":        "describe_table",
			"description": "Show columns, types, and nullability for an allowlisted table. Columns that would be masked in query results are flagged.",
			"inputSchema": objSchema(map[string]any{
				"table": strProp(`Table name, optionally schema-qualified (e.g. "public.users").`),
			}, "table"),
		},
	}
}

func (s *Server) onToolCall(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: -32602, Message: "invalid params"}
	}
	args := map[string]any{}
	if len(p.Arguments) > 0 {
		_ = json.Unmarshal(p.Arguments, &args)
	}

	switch p.Name {
	case "run_query":
		return s.toolRunQuery(ctx, argString(args, "sql")), nil
	case "list_tables":
		return s.toolListTables(ctx), nil
	case "describe_table":
		return s.toolDescribeTable(ctx, argString(args, "table")), nil
	default:
		return toolError("unknown tool: " + p.Name), nil
	}
}

func (s *Server) toolRunQuery(ctx context.Context, sql string) any {
	if strings.TrimSpace(sql) == "" {
		return toolError("`sql` is required")
	}
	v, err := guard.Validate(s.cfg, sql)
	if err != nil {
		return toolError("query rejected: " + err.Error())
	}
	res, err := s.db.RunQuery(ctx, sql, v)
	if err != nil {
		return toolError("execution error: " + err.Error())
	}
	return toolJSON(res)
}

func (s *Server) toolListTables(ctx context.Context) any {
	tables, err := s.db.ListTables(ctx)
	if err != nil {
		return toolError("error: " + err.Error())
	}
	return toolJSON(map[string]any{"tables": tables, "count": len(tables)})
}

func (s *Server) toolDescribeTable(ctx context.Context, table string) any {
	if strings.TrimSpace(table) == "" {
		return toolError("`table` is required")
	}
	schema, name := splitTable(table)
	cols, err := s.db.DescribeTable(ctx, schema, name)
	if err != nil {
		return toolError("error: " + err.Error())
	}
	return toolJSON(map[string]any{"table": table, "columns": cols})
}

// --- small helpers ---------------------------------------------------------

func objSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func argString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func splitTable(t string) (schema, name string) {
	t = strings.TrimSpace(t)
	if i := strings.LastIndex(t, "."); i >= 0 {
		return t[:i], t[i+1:]
	}
	return "", t
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": msg}},
		"isError": true,
	}
}

func toolJSON(v any) map[string]any {
	buf, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError("could not encode result: " + err.Error())
	}
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(buf)}},
		"isError": false,
	}
}
