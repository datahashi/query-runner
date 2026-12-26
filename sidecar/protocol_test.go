package main

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeStatementError struct{ msg string }

func (e fakeStatementError) Error() string    { return e.msg }
func (e fakeStatementError) SqlState() string { return "42601" }

type fakeDriver struct{}

func (d *fakeDriver) Open(name string) (driver.Conn, error) {
	if name == "bad-open-dsn" {
		return nil, errors.New("dial failed for bad-open-dsn")
	}
	return &fakeConn{dsn: name}, nil
}

type fakeConn struct {
	dsn string
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }

func (c *fakeConn) Ping(ctx context.Context) error {
	if c.dsn == "ping-fail-dsn" {
		return errors.New("connection refused for ping-fail-dsn")
	}
	return nil
}

func (c *fakeConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	switch query {
	case "ARG_TYPES":
		data := make([][]driver.Value, len(args))
		for i, a := range args {
			data[i] = []driver.Value{fmt.Sprintf("%T %v", a.Value, a.Value)}
		}
		return &fakeRows{cols: []string{"arg"}, colTypes: []string{"VARCHAR"}, data: data}, nil
	case "SELECT NORMALIZED":
		ts := time.Date(2026, 5, 1, 12, 30, 0, 123000000, time.FixedZone("UTC+2", 2*3600))
		return &fakeRows{
			cols:     []string{"txt", "bin", "ts", "num", "nilcol"},
			colTypes: []string{"VARCHAR", "VARBINARY", "TIMESTAMP", "INT", "VARCHAR"},
			data: [][]driver.Value{
				{[]byte("hello"), []byte{0xde, 0xad, 0xbe, 0xef}, ts, int64(7), nil},
				{[]byte("world"), []byte{0x01, 0x02}, ts, int64(8), nil},
				{[]byte("extra"), []byte{0x03}, ts, int64(9), nil},
			},
		}, nil
	case "QUERY_FAILED":
		return nil, fakeStatementError{msg: "syntax error near FROM"}
	case "UNREACHABLE_LEAK":
		return nil, errors.New("lost socket to " + c.dsn)
	case "SLOW":
		<-ctx.Done()
		return nil, ctx.Err()
	default:
		return &fakeRows{
			cols:     []string{"arg0"},
			colTypes: []string{"VARCHAR"},
			data:     [][]driver.Value{{args[0].Value}},
		}, nil
	}
}

type fakeRows struct {
	cols     []string
	colTypes []string
	data     [][]driver.Value
	idx      int
}

func (r *fakeRows) Columns() []string                       { return r.cols }
func (r *fakeRows) ColumnTypeDatabaseTypeName(i int) string { return r.colTypes[i] }
func (r *fakeRows) Close() error                            { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var registerFakeOnce sync.Once

func ensureFakeDriver() {
	registerFakeOnce.Do(func() {
		sql.Register("sidecar_fake", &fakeDriver{})
	})
}

func fakeOpener(_ context.Context, _ string, dsn string, _ int, _ EgressMode, _ bool) (*sql.DB, error) {
	ensureFakeDriver()
	db, err := sql.Open("sidecar_fake", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func writeJSON(t *testing.T, w io.Writer, msg any) {
	t.Helper()
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, r *bufio.Reader) map[string]any {
	t.Helper()
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(line, &out); err != nil {
		t.Fatalf("unmarshal %q: %v", string(line), err)
	}
	return out
}

func TestProtocol_AllMessageShapesAndNormalization(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(context.Background(), inR, outW, fakeOpener)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)

	const dsn = "user:secret-pass-42@fake.host:443/db"
	writeJSON(t, inW, map[string]any{
		"op":            "open",
		"engine":        "snowflake",
		"dsn":           dsn,
		"max_conns":     2,
		"egress":        "public_only",
		"allow_private": false,
	})

	opened := readJSON(t, reader)
	if opened["op"] != "opened" {
		t.Fatalf("expected opened, got %+v", opened)
	}

	// 1. Ping succeeds with done.
	writeJSON(t, inW, map[string]any{"op": "ping", "id": 1})
	pingReply := readJSON(t, reader)
	if pingReply["id"] != float64(1) || pingReply["done"] == nil {
		t.Fatalf("expected ping done, got %+v", pingReply)
	}

	// 2. Query with normalization (text []byte, binary base64, UTC RFC3339Nano, null) and truncation.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         2,
		"sql":        "SELECT NORMALIZED",
		"args":       []any{},
		"max_rows":   2,
		"timeout_ms": 5000,
	})
	colReply := readJSON(t, reader)
	if colReply["id"] != float64(2) {
		t.Fatalf("unexpected columns id: %+v", colReply)
	}
	cols := colReply["columns"].([]any)
	if len(cols) != 5 {
		t.Fatalf("expected 5 columns, got %d", len(cols))
	}

	row1 := readJSON(t, reader)["row"].([]any)
	if row1[0] != "hello" {
		t.Fatalf("text bytes should decode as string, got %#v", row1[0])
	}
	wantBin := base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef})
	if row1[1] != wantBin {
		t.Fatalf("binary bytes = %#v, want %q", row1[1], wantBin)
	}
	if row1[2] != "2026-05-01T10:30:00.123Z" {
		t.Fatalf("timestamp = %#v, want UTC RFC3339Nano", row1[2])
	}
	if row1[3] != float64(7) || row1[4] != nil {
		t.Fatalf("scalar/null mismatch: %#v", row1)
	}

	_ = readJSON(t, reader) // row 2
	doneMsg := readJSON(t, reader)
	doneObj := doneMsg["done"].(map[string]any)
	if doneObj["rows"] != float64(2) || doneObj["truncated"] != true || doneObj["bytes_scanned"] != float64(0) {
		t.Fatalf("unexpected done payload: %+v", doneObj)
	}

	// 3. Query with args.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         3,
		"sql":        "SELECT ?",
		"args":       []any{"bound-arg"},
		"max_rows":   5,
		"timeout_ms": 5000,
	})
	_ = readJSON(t, reader) // columns
	argRow := readJSON(t, reader)["row"].([]any)
	if argRow[0] != "bound-arg" {
		t.Fatalf("bound arg mismatch: %#v", argRow)
	}
	_ = readJSON(t, reader) // done

	// 4. A statement error carries its SQLSTATE.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         4,
		"sql":        "QUERY_FAILED",
		"args":       []any{},
		"max_rows":   5,
		"timeout_ms": 5000,
	})
	qfErr := readJSON(t, reader)["error"].(map[string]any)
	if qfErr["class"] != "driver" || qfErr["sqlstate"] != "42601" {
		t.Fatalf("expected a driver error with SQLSTATE 42601, got %+v", qfErr)
	}

	// 5. A driver error without a code scrubs the DSN and its password.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         5,
		"sql":        "UNREACHABLE_LEAK",
		"args":       []any{},
		"max_rows":   5,
		"timeout_ms": 5000,
	})
	unreachErr := readJSON(t, reader)["error"].(map[string]any)
	if unreachErr["class"] != "driver" || unreachErr["sqlstate"] != nil || unreachErr["reason"] != nil {
		t.Fatalf("expected a driver error without a code, got %+v", unreachErr)
	}
	if strings.Contains(unreachErr["detail"].(string), "secret-pass-42") {
		t.Fatalf("DSN secret leaked in error detail: %+v", unreachErr)
	}

	// 6. cancel stops an in-flight slow query with timeout class.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         6,
		"sql":        "SLOW",
		"args":       []any{},
		"max_rows":   5,
		"timeout_ms": 5000,
	})
	time.Sleep(20 * time.Millisecond)
	writeJSON(t, inW, map[string]any{"op": "cancel", "id": 6})
	cancelErr := readJSON(t, reader)["error"].(map[string]any)
	if cancelErr["class"] != "timeout" {
		t.Fatalf("expected timeout on cancel, got %+v", cancelErr)
	}

	// 7. timeout_ms triggers timeout class.
	writeJSON(t, inW, map[string]any{
		"op":         "query",
		"id":         7,
		"sql":        "SLOW",
		"args":       []any{},
		"max_rows":   5,
		"timeout_ms": 40,
	})
	timeoutErr := readJSON(t, reader)["error"].(map[string]any)
	if timeoutErr["class"] != "timeout" {
		t.Fatalf("expected timeout on deadline, got %+v", timeoutErr)
	}

	// 8. close exits cleanly.
	writeJSON(t, inW, map[string]any{"op": "close"})
	_ = inW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("run returned error on close: %v", err)
	}
}

func TestProtocol_OpenErrorScrubsDSN(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(context.Background(), inR, outW, fakeOpener)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	writeJSON(t, inW, map[string]any{
		"op":            "open",
		"engine":        "snowflake",
		"dsn":           "bad-open-dsn",
		"max_conns":     1,
		"egress":        "public_only",
		"allow_private": false,
	})

	reply := readJSON(t, reader)
	if reply["op"] != "open_error" || reply["class"] != "unreachable" {
		t.Fatalf("expected open_error unreachable, got %+v", reply)
	}
	if strings.Contains(reply["detail"].(string), "bad-open-dsn") {
		t.Fatalf("DSN leaked in open_error detail: %+v", reply)
	}
	_ = inW.Close()
	if err := <-doneCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
