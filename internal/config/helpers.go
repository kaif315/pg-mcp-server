package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// envVal treats name as the NAME of an environment variable and returns its
// value (the config.yaml + .env convention). An empty name yields "".
func envVal(name string) string {
	if name == "" {
		return ""
	}
	return os.Getenv(name)
}

type dsnParts struct {
	host, port, user, password, dbName, sslmode string
}

func buildDSN(p dsnParts) string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(p.user, p.password),
		Host:   p.host + ":" + p.port,
		Path:   "/" + p.dbName,
	}
	q := url.Values{}
	q.Set("sslmode", p.sslmode)
	q.Set("application_name", appName)
	u.RawQuery = q.Encode()
	return u.String()
}

// resolvePath returns explicit if set, else looks for filename in the cwd and
// then next to the executable, so the server finds its files regardless of the
// working directory the MCP client launches it in.
func resolvePath(explicit, filename string) string {
	if explicit != "" {
		return explicit
	}
	if _, err := os.Stat(filename); err == nil {
		return filename
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), filename)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filename
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		if it = lower(it); it != "" {
			m[it] = true
		}
	}
	return m
}

// splitQual returns "qualifier.column" (last two dotted segments) for a
// qualified PII entry, or "" for a bare column name.
func splitQual(p string) string {
	if !strings.Contains(p, ".") {
		return ""
	}
	parts := strings.Split(p, ".")
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func valOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func atoiOr(v string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
		return n
	}
	return def
}

func orName(name, fallback string) string {
	if name == "" {
		return fallback
	}
	return name
}
