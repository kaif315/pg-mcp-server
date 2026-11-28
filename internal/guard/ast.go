package guard

import "strings"

// walk recursively visits every map node in a decoded parse tree.
func walk(v any, visit func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		visit(t)
		for _, child := range t {
			walk(child, visit)
		}
	case []any:
		for _, child := range t {
			walk(child, visit)
		}
	}
}

// columnRefName extracts (qualifier, column, isStar) from a ColumnRef node.
func columnRefName(cr map[string]any) (qualifier, column string, isStar bool) {
	fields, _ := cr["fields"].([]any)
	var names []string
	for _, f := range fields {
		fm, _ := f.(map[string]any)
		if _, ok := fm["A_Star"]; ok {
			isStar = true
			continue
		}
		if s, ok := fm["String"].(map[string]any); ok {
			if sval, ok := s["sval"].(string); ok {
				names = append(names, sval)
			}
		}
	}
	switch len(names) {
	case 0:
		return "", "", isStar
	case 1:
		return "", names[0], isStar
	default:
		return names[len(names)-2], names[len(names)-1], isStar
	}
}

// funcCallName returns the (schema-stripped, lowercased) name of a FuncCall.
func funcCallName(fc map[string]any) string {
	parts, _ := fc["funcname"].([]any)
	if len(parts) == 0 {
		return ""
	}
	last, _ := parts[len(parts)-1].(map[string]any)
	s, _ := last["String"].(map[string]any)
	name, _ := s["sval"].(string)
	return strings.ToLower(name)
}

// resTargetOutputName returns the name Postgres gives this output column: the
// explicit alias, else the bare column name for a simple ColumnRef, else "".
func resTargetOutputName(rt map[string]any) string {
	if name, ok := rt["name"].(string); ok && name != "" {
		return name
	}
	if val, ok := rt["val"].(map[string]any); ok {
		if cr, ok := val["ColumnRef"].(map[string]any); ok {
			if _, col, star := columnRefName(cr); !star {
				return col
			}
		}
	}
	return ""
}

// leftmostSelect follows set operations (UNION/INTERSECT/EXCEPT) down the left
// arm to the SELECT whose targetList defines the output columns.
func leftmostSelect(sel map[string]any) map[string]any {
	for {
		larg, ok := sel["larg"].(map[string]any)
		if !ok {
			return sel
		}
		inner, ok := larg["SelectStmt"].(map[string]any)
		if !ok {
			return sel
		}
		sel = inner
	}
}

func tableLabel(schema, name string) string {
	if schema != "" {
		return schema + "." + name
	}
	return name
}

// collectCTENames returns the set of WITH/CTE names (lowercased) defined
// anywhere in the tree, so RangeVars referring to them can be exempted from the
// physical-table allowlist.
func collectCTENames(node any) map[string]bool {
	names := map[string]bool{}
	walk(node, func(n map[string]any) {
		if cte, ok := n["CommonTableExpr"].(map[string]any); ok {
			if name, ok := cte["ctename"].(string); ok && name != "" {
				names[strings.ToLower(name)] = true
			}
		}
	})
	return names
}
