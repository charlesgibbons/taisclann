// Package mcpclient is a small client for the Model Context Protocol, enough
// for discovery: start a session with a server, list its tools and call one.
// It speaks both transports: Streamable HTTP, for servers reached over the
// network, and stdio, for servers run as a local program (such as Turbot's
// Steampipe MCP server).
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProtocolVersion is the version this client asks for.
const ProtocolVersion = "2025-06-18"

// Tool is one tool a server offers.
type Tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Annotations struct {
		ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`
		DestructiveHint *bool `json:"destructiveHint,omitempty"`
	} `json:"annotations"`
}

// ReadOnly reports whether a tool may be called by discovery: one its server
// marks as changing nothing, or that it does not mark as writing or
// destroying.
func (t Tool) ReadOnly() bool {
	if t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
		return false
	}
	if t.Annotations.ReadOnlyHint != nil && !*t.Annotations.ReadOnlyHint {
		return false
	}
	return true
}

// Result is a tool's answer.
type Result struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text,omitempty"`
	} `json:"content"`
	StructuredContent any  `json:"structuredContent,omitempty"`
	IsError           bool `json:"isError,omitempty"`
}

// Text joins the answer's text blocks.
func (r Result) Text() string {
	var b strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" {
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// JSON returns the answer as data: its structured content, else its text
// read as JSON.
func (r Result) JSON() (any, error) {
	if r.StructuredContent != nil {
		return r.StructuredContent, nil
	}
	for _, c := range r.Content {
		if c.Type != "text" {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(c.Text), &v); err == nil {
			return v, nil
		}
	}
	text := r.Text()
	if len(text) > 200 {
		text = text[:200] + "…"
	}
	return nil, fmt.Errorf("the tool answered with text, not JSON: %q", text)
}

// ServerInfo is what a server says about itself when the session starts.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type transport interface {
	// roundTrip sends a request and returns the response with its id.
	roundTrip(ctx context.Context, m message) (message, error)
	notify(ctx context.Context, m message) error
	close() error
}

// Client is a session with one MCP server.
type Client struct {
	t      transport
	nextID atomic.Int64
	Server ServerInfo
}

func (c *Client) request(ctx context.Context, method string, params any, out any) error {
	id := c.nextID.Add(1)
	resp, err := c.t.roundTrip(ctx, message{JSONRPC: "2.0", ID: json.RawMessage(fmt.Sprint(id)), Method: method, Params: params})
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s: %s (%d)", method, resp.Error.Message, resp.Error.Code)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

// Initialize starts the session.
func (c *Client) Initialize(ctx context.Context) error {
	var res struct {
		ProtocolVersion string     `json:"protocolVersion"`
		ServerInfo      ServerInfo `json:"serverInfo"`
	}
	err := c.request(ctx, "initialize", map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "taisclann-collector", "version": "1"}}, &res)
	if err != nil {
		return err
	}
	c.Server = res.ServerInfo
	if h, ok := c.t.(*httpTransport); ok {
		h.version = res.ProtocolVersion
	}
	return c.t.notify(ctx, message{JSONRPC: "2.0", Method: "notifications/initialized"})
}

// Tools lists every tool, following pages.
func (c *Client) Tools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for i := 0; i < 50; i++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var res struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := c.request(ctx, "tools/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return all, nil
}

// Call calls a tool. A tool that reports an error returns it as the error.
func (c *Client) Call(ctx context.Context, name string, args map[string]any) (Result, error) {
	var res Result
	if args == nil {
		args = map[string]any{}
	}
	if err := c.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &res); err != nil {
		return res, err
	}
	if res.IsError {
		text := res.Text()
		if len(text) > 500 {
			text = text[:500] + "…"
		}
		return res, fmt.Errorf("tool %s failed: %s", name, text)
	}
	return res, nil
}

// Close ends the session, stopping a local server.
func (c *Client) Close() error { return c.t.close() }

// ---- Streamable HTTP ----------------------------------------------------

type httpTransport struct {
	url     string
	headers map[string]string
	hc      *http.Client
	session string
	version string
	mu      sync.Mutex
}

// NewHTTP makes a client for a server at url. headers carry authentication,
// such as Authorization.
func NewHTTP(url string, headers map[string]string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	return &Client{t: &httpTransport{url: url, headers: headers, hc: hc}}
}

func (h *httpTransport) post(ctx context.Context, m message) (*http.Response, error) {
	body, _ := json.Marshal(m)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range h.headers {
		req.Header.Set(k, v)
	}
	h.mu.Lock()
	if h.session != "" {
		req.Header.Set("Mcp-Session-Id", h.session)
	}
	if h.version != "" {
		req.Header.Set("MCP-Protocol-Version", h.version)
	}
	h.mu.Unlock()
	resp, err := h.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.mu.Lock()
		h.session = sid
		h.mu.Unlock()
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		resp.Body.Close()
		return nil, fmt.Errorf("the MCP server refused the credentials (%d)", resp.StatusCode)
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("the MCP server answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (h *httpTransport) roundTrip(ctx context.Context, m message) (message, error) {
	resp, err := h.post(ctx, m)
	if err != nil {
		return message{}, err
	}
	defer resp.Body.Close()
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		return readSSE(resp.Body, m.ID)
	}
	var out message
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&out); err != nil {
		return message{}, fmt.Errorf("the MCP server's answer is not JSON-RPC: %v", err)
	}
	return out, nil
}

// readSSE reads an event stream until the response to id.
func readSSE(r io.Reader, id json.RawMessage) (message, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	var data strings.Builder
	flush := func() (message, bool) {
		defer data.Reset()
		if data.Len() == 0 {
			return message{}, false
		}
		var m message
		if json.Unmarshal([]byte(data.String()), &m) == nil && m.Method == "" && string(m.ID) == string(id) {
			return m, true
		}
		return message{}, false
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if m, ok := flush(); ok {
				return m, nil
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteString("\n")
			}
			data.WriteString(strings.TrimPrefix(v, " "))
		}
	}
	if m, ok := flush(); ok {
		return m, nil
	}
	return message{}, errors.New("the MCP server's event stream ended without an answer")
}

func (h *httpTransport) notify(ctx context.Context, m message) error {
	resp, err := h.post(ctx, m)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (h *httpTransport) close() error {
	h.mu.Lock()
	sid := h.session
	h.mu.Unlock()
	if sid == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, h.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Mcp-Session-Id", sid)
	for k, v := range h.headers {
		req.Header.Set(k, v)
	}
	if resp, err := h.hc.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// ---- stdio ---------------------------------------------------------------

type stdioTransport struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan []byte
	done   chan struct{}
	stderr *tail
	mu     sync.Mutex
}

// tail keeps the last few kilobytes a program wrote, for error messages.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = t.buf[len(t.buf)-4096:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// NewStdio starts a server program and talks to it over its standard input
// and output. env is the program's whole environment.
func NewStdio(command string, args, env []string) (*Client, error) {
	cmd := exec.Command(command, args...)
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	st := &stdioTransport{cmd: cmd, stdin: stdin, lines: make(chan []byte, 16), done: make(chan struct{}), stderr: &tail{}}
	cmd.Stderr = st.stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the MCP server %s: %w", command, err)
	}
	go func() {
		defer close(st.done)
		rd := bufio.NewReaderSize(stdout, 1<<20)
		for {
			line, err := rd.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				st.lines <- line
			}
			if err != nil {
				return
			}
		}
	}()
	return &Client{t: st}, nil
}

func (s *stdioTransport) write(m message) error {
	b, _ := json.Marshal(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.stdin.Write(append(b, '\n'))
	return err
}

func (s *stdioTransport) roundTrip(ctx context.Context, m message) (message, error) {
	if err := s.write(m); err != nil {
		return message{}, s.died(err)
	}
	for {
		select {
		case <-ctx.Done():
			return message{}, fmt.Errorf("the MCP server did not answer %s in time", m.Method)
		case <-s.done:
			// Lines read before it stopped may still be waiting.
			select {
			case line := <-s.lines:
				if out, ok := s.handle(line, m.ID); ok {
					return out, nil
				}
				continue
			default:
			}
			return message{}, s.died(nil)
		case line := <-s.lines:
			if out, ok := s.handle(line, m.ID); ok {
				return out, nil
			}
		}
	}
}

// handle reads one line from the server: the answer to id, or a request or
// notification of its own, which it answers or ignores.
func (s *stdioTransport) handle(line []byte, id json.RawMessage) (message, bool) {
	var in message
	if json.Unmarshal(line, &in) != nil {
		return message{}, false // a log line on stdout
	}
	if in.Method != "" {
		if in.ID != nil { // the server asks something: only ping is answered
			if in.Method == "ping" {
				_ = s.write(message{JSONRPC: "2.0", ID: in.ID, Result: json.RawMessage("{}")})
			} else {
				_ = s.write(message{JSONRPC: "2.0", ID: in.ID, Error: &rpcError{Code: -32601, Message: "not supported by this client"}})
			}
		}
		return message{}, false
	}
	return in, string(in.ID) == string(id)
}

func (s *stdioTransport) died(err error) error {
	msg := "the MCP server stopped"
	if e := s.stderr.String(); e != "" {
		msg += ": " + e
	} else if err != nil {
		msg += ": " + err.Error()
	}
	return errors.New(msg)
}

func (s *stdioTransport) notify(_ context.Context, m message) error { return s.write(m) }

func (s *stdioTransport) close() error {
	_ = s.stdin.Close()
	exited := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(exited) }()
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		_ = s.cmd.Process.Kill()
		<-exited
	}
	return nil
}
