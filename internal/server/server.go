// Package server implements the MCP stdio transport (newline-delimited
// JSON-RPC 2.0) and dispatches tool calls. Hand-rolled to keep the dependency
// surface minimal.
package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"

	"github.com/kaif315/pg-mcp-server/internal/config"
	"github.com/kaif315/pg-mcp-server/internal/database"
)

const (
	serverName      = "pg-mcp-readonly"
	serverVersion   = "0.1.0"
	defaultProtocol = "2025-06-18"
)

// Server wires the config and database into the MCP protocol.
type Server struct {
	cfg *config.Config
	db  *database.DB
	out *bufio.Writer
}

func New(cfg *config.Config, db *database.DB) *Server {
	return &Server{cfg: cfg, db: db}
}

// Serve reads JSON-RPC requests from in and writes responses to out until EOF.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) {
	reader := bufio.NewReader(in)
	s.out = bufio.NewWriter(out)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			s.handleLine(ctx, line)
		}
		if err != nil {
			return // EOF or read error: client disconnected.
		}
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte) {
	line = []byte(strings.TrimSpace(string(line)))
	if len(line) == 0 {
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.reply(nil, nil, &rpcError{Code: -32700, Message: "parse error"})
		return
	}
	isNotification := len(req.ID) == 0 // no id => notification, no response
	result, rerr := s.dispatch(ctx, req)
	if isNotification {
		return
	}
	s.reply(req.ID, result, rerr)
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return s.onInitialize(req.Params), nil
	case "notifications/initialized", "notifications/cancelled":
		return nil, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolDefs()}, nil
	case "tools/call":
		return s.onToolCall(ctx, req.Params)
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
}

func (s *Server) onInitialize(params json.RawMessage) any {
	protocol := defaultProtocol
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
		protocol = p.ProtocolVersion // echo the client's version.
	}
	return map[string]any{
		"protocolVersion": protocol,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
	}
}

func (s *Server) reply(id json.RawMessage, result any, rerr *rpcError) {
	buf, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: rerr})
	if err != nil {
		log.Printf("marshal response: %v", err)
		return
	}
	s.out.Write(buf)
	s.out.WriteByte('\n')
	s.out.Flush()
}
