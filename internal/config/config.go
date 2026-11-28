// Package config loads config.yaml and resolves the environment-variable-named
// values it references from .env, following a config.yaml + .env
// convention. Values under `database` and `server` are the NAMES of env vars
// (the real values live in .env); values under `rules` are literal policy.
package config

import (
	"fmt"
	"os"

	"github.com/joho/godotenv"
	"gopkg.in/yaml.v3"
)

// Policy option values.
const (
	PolicyAllowlist = "allowlist"
	PolicyAllowAll  = "allow_all"
	PolicyMask      = "mask"
	PolicyBlock     = "block"

	appName = "pg-mcp-readonly"
)

var systemSchemas = map[string]bool{
	"pg_catalog": true, "information_schema": true, "pg_toast": true,
}

// fileConfig is the on-disk shape of config.yaml.
type fileConfig struct {
	Database struct {
		Host     string `yaml:"host"`
		Port     string `yaml:"port"`
		Username string `yaml:"username"`
		Password string `yaml:"password"`
		DB       string `yaml:"db"`
		SSLMode  string `yaml:"sslmode"`
	} `yaml:"database"`
	Server struct {
		MaxRows            string `yaml:"max_rows"`
		StatementTimeoutMs string `yaml:"statement_timeout_ms"`
	} `yaml:"server"`
	Rules Rules `yaml:"rules"`
}

// Rules is the access-control policy (literal values in config.yaml).
type Rules struct {
	Tables  TablePolicy  `yaml:"tables"`
	Columns ColumnPolicy `yaml:"columns"`
}

type TablePolicy struct {
	Policy string   `yaml:"policy"` // allowlist | allow_all
	Allow  []string `yaml:"allow"`
	Deny   []string `yaml:"deny"`
}

type ColumnPolicy struct {
	Policy         string   `yaml:"policy"` // mask | block
	BlockInFilters bool     `yaml:"block_in_filters"`
	MaskValue      string   `yaml:"mask_value"`
	PII            []string `yaml:"pii"`
}

// Config is the resolved, ready-to-use configuration.
type Config struct {
	DSN                string
	MaxRows            int
	StatementTimeoutMs int
	Rules              Rules

	allowTables map[string]bool
	denyTables  map[string]bool
	piiBare     map[string]bool // column name, any table
	piiQual     map[string]bool // qualifier.column
}

// Load reads .env (envPath) then config.yaml (configPath). Empty paths fall
// back to ".env" / "config.yaml" in the cwd or next to the executable.
func Load(configPath, envPath string) (*Config, error) {
	if p := resolvePath(envPath, ".env"); p != "" {
		_ = godotenv.Load(p) // absent .env is fine; process env still applies.
	}
	cp := resolvePath(configPath, "config.yaml")
	raw, err := os.ReadFile(cp)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", cp, err)
	}
	var fc fileConfig
	if err := yaml.Unmarshal(raw, &fc); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", cp, err)
	}

	host := envVal(fc.Database.Host)
	dbName := envVal(fc.Database.DB)
	if host == "" || dbName == "" {
		return nil, fmt.Errorf(
			"database not configured: set %s and %s in .env",
			orName(fc.Database.Host, "<host var>"), orName(fc.Database.DB, "<db var>"))
	}
	c := &Config{
		DSN: buildDSN(dsnParts{
			host:     host,
			port:     valOr(envVal(fc.Database.Port), "5432"),
			user:     envVal(fc.Database.Username),
			password: envVal(fc.Database.Password),
			dbName:   dbName,
			sslmode:  valOr(envVal(fc.Database.SSLMode), "disable"),
		}),
		MaxRows:            atoiOr(envVal(fc.Server.MaxRows), 1000),
		StatementTimeoutMs: atoiOr(envVal(fc.Server.StatementTimeoutMs), 15000),
		Rules:              fc.Rules,
	}
	c.normalizeRules()
	return c, nil
}

func (c *Config) normalizeRules() {
	if c.Rules.Tables.Policy == "" {
		c.Rules.Tables.Policy = PolicyAllowlist
	}
	if c.Rules.Columns.Policy == "" {
		c.Rules.Columns.Policy = PolicyMask
	}
	if c.Rules.Columns.MaskValue == "" {
		c.Rules.Columns.MaskValue = "***REDACTED***"
	}
	c.allowTables = toSet(c.Rules.Tables.Allow)
	c.denyTables = toSet(c.Rules.Tables.Deny)
	c.piiBare, c.piiQual = map[string]bool{}, map[string]bool{}
	for _, p := range c.Rules.Columns.PII {
		p = lower(p)
		if p == "" {
			continue
		}
		if parts := splitQual(p); parts != "" {
			c.piiQual[parts] = true
		} else {
			c.piiBare[p] = true
		}
	}
}

// MaskValue returns the redaction placeholder.
func (c *Config) MaskValue() string { return c.Rules.Columns.MaskValue }

// ColumnPolicyBlock reports whether PII references should be rejected outright.
func (c *Config) ColumnPolicyBlock() bool { return c.Rules.Columns.Policy == PolicyBlock }

// BlockPIIInFilters reports whether PII may appear only as output columns.
func (c *Config) BlockPIIInFilters() bool { return c.Rules.Columns.BlockInFilters }

// IsTableAllowed reports whether schema.name may be read.
func (c *Config) IsTableAllowed(schema, name string) bool {
	schema, name = lower(schema), lower(name)
	qualified := name
	if schema != "" {
		qualified = schema + "." + name
	}
	if c.Rules.Tables.Policy == PolicyAllowlist {
		return c.allowTables[name] || c.allowTables[qualified]
	}
	if systemSchemas[schema] {
		return false
	}
	return !c.denyTables[name] && !c.denyTables[qualified]
}

// IsPIIColumn reports whether a column reference is PII.
func (c *Config) IsPIIColumn(qualifier, column string) bool {
	column = lower(column)
	if c.piiBare[column] {
		return true
	}
	return qualifier != "" && c.piiQual[lower(qualifier)+"."+column]
}

// IsBarePII reports whether a column name matches a bare (any-table) PII rule.
func (c *Config) IsBarePII(column string) bool { return c.piiBare[lower(column)] }

// New builds a Config from an explicit rule set, with default limits and no
// DSN. Useful for tests and programmatic construction (the query-policy methods
// work; database connection does not).
func New(rules Rules) *Config {
	c := &Config{Rules: rules, MaxRows: 1000, StatementTimeoutMs: 15000}
	c.normalizeRules()
	return c
}
