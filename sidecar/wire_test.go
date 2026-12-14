package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/snowflakedb/gosnowflake/v2"
	"google.golang.org/api/googleapi"
)

// wireSnapshot holds the lines this sidecar writes for each case below. The runner's
// tests play the same lines and check that its answer equals a native driver's answer.
var wireSnapshot = filepath.Join("..", "testdata", "snapshots", "sidecar", "wire.json")

type wireResult struct {
	cols  []string
	types []string
	data  [][]driver.Value
}

type databricksExecError struct{ state, msg string }

func (e databricksExecError) Error() string    { return e.msg }
func (e databricksExecError) SqlState() string { return e.state }

// wireCases are driver outcomes as each vendor's driver hands them to database/sql.
var wireCases = []struct {
	name   string
	result *wireResult
	err    error
}{
	{name: "snowflake_statement_error", err: &gosnowflake.SnowflakeError{
		Number: 1003, SQLState: "42000",
		Message: "SQL compilation error: syntax error line 1 at position 7 unexpected 'FORM'.",
	}},
	{name: "snowflake_connection_error", err: &gosnowflake.SnowflakeError{
		Number: 390114, SQLState: "08001", Message: "Authentication token has expired.",
	}},
	{name: "snowflake_statement_timeout", err: &gosnowflake.SnowflakeError{
		Number: 630, SQLState: "57014", Message: "Statement reached its statement or warehouse timeout of 10 second(s) and was canceled.",
	}},
	{name: "databricks_statement_error", err: databricksExecError{
		state: "42P01", msg: "[TABLE_OR_VIEW_NOT_FOUND] The table or view `sales` cannot be found.",
	}},
	{name: "bigquery_statement_error", err: &googleapi.Error{
		Code: 400, Message: "Syntax error: Unexpected identifier \"FORM\" at [1:10]",
		Errors: []googleapi.ErrorItem{{Reason: "invalidQuery", Message: "Syntax error: Unexpected identifier \"FORM\" at [1:10]"}},
	}},
	{name: "bigquery_quota_error", err: &googleapi.Error{
		Code: 403, Message: "Exceeded rate limits",
		Errors: []googleapi.ErrorItem{{Reason: "rateLimitExceeded", Message: "Exceeded rate limits"}},
	}},
	{name: "driver_error_without_code", err: errors.New("read tcp: connection reset by peer")},
	{name: "snowflake_numbers", result: &wireResult{
		cols:  []string{"n", "big", "zero_scale", "ratio", "tiny"},
		types: []string{"FIXED", "FIXED", "FIXED", "REAL", "REAL"},
		data: [][]driver.Value{
			{"42", "-12345678901234567890.50", "0.000", "1.5", "2.5e-07"},
			{nil, "7", "1", "-0", "1e+21"},
		},
	}},
	{name: "snowflake_non_finite_real", result: &wireResult{
		cols: []string{"ratio"}, types: []string{"REAL"},
		data: [][]driver.Value{{"NaN"}},
	}},
	{name: "databricks_values", result: &wireResult{
		cols:  []string{"amount", "share", "id", "ok", "name", "blob", "at", "day"},
		types: []string{"DECIMAL", "DOUBLE", "BIGINT", "BOOLEAN", "STRING", "BINARY", "TIMESTAMP", "DATE"},
		data: [][]driver.Value{{
			"-9876.543210", 1e-7, int64(9007199254740993), true, []byte("café"), []byte{0xde, 0xad},
			time.Date(2026, 8, 15, 19, 34, 56, 789012000, time.FixedZone("+07", 7*3600)),
			time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC),
		}},
	}},
	{name: "bigquery_non_finite_float", result: &wireResult{
		cols: []string{"ratio"}, types: []string{"FLOAT64"},
		data: [][]driver.Value{{math.Inf(-1)}},
	}},
}

// readWireLine keeps numbers as their literal text, as the runner reads them.
func readWireLine(t *testing.T, r *bufio.Reader) map[string]any {
	t.Helper()
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("unmarshal %q: %v", string(line), err)
	}
	return out
}

type wireDriver struct{}

func (wireDriver) Open(string) (driver.Conn, error) { return wireConn{}, nil }

type wireConn struct{}

func (wireConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (wireConn) Close() error                        { return nil }
func (wireConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }

func (wireConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	for _, c := range wireCases {
		if c.name != query {
			continue
		}
		if c.err != nil {
			return nil, c.err
		}
		return &fakeRows{cols: c.result.cols, colTypes: c.result.types, data: c.result.data}, nil
	}
	return nil, errors.New("no wire case " + query)
}

var registerWireOnce sync.Once

func wireOpener(context.Context, string, string, int, EgressMode, bool) (*sql.DB, error) {
	registerWireOnce.Do(func() { sql.Register("sidecar_wire", wireDriver{}) })
	return sql.Open("sidecar_wire", "")
}

func TestWireLinesMatchTheSnapshot(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		_ = run(context.Background(), inR, outW, wireOpener)
		_ = outW.Close()
	}()
	reader := bufio.NewReader(outR)
	writeJSON(t, inW, map[string]any{"op": "open", "engine": "snowflake", "dsn": "wire"})
	if opened := readJSON(t, reader); opened["op"] != "opened" {
		t.Fatalf("expected opened, got %+v", opened)
	}

	type wireCase struct {
		Name  string           `json:"name"`
		Lines []map[string]any `json:"lines"`
	}
	got := struct {
		Cases []wireCase `json:"cases"`
	}{}
	for i, c := range wireCases {
		writeJSON(t, inW, map[string]any{
			"op": "query", "id": i + 1, "sql": c.name, "max_rows": 10, "timeout_ms": 5000,
		})
		var lines []map[string]any
		for {
			line := readWireLine(t, reader)
			delete(line, "id")
			lines = append(lines, line)
			if line["done"] != nil || line["error"] != nil {
				break
			}
		}
		got.Cases = append(got.Cases, wireCase{Name: c.name, Lines: lines})
	}
	writeJSON(t, inW, map[string]any{"op": "close"})
	_ = inW.Close()

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_SNAPSHOTS") == "1" {
		if err := os.MkdirAll(filepath.Dir(wireSnapshot), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wireSnapshot, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(wireSnapshot)
	if err != nil {
		t.Fatalf("%v (run with UPDATE_SNAPSHOTS=1 to write it)", err)
	}
	if !bytes.Equal(want, buf.Bytes()) {
		t.Fatalf("%s differs (run with UPDATE_SNAPSHOTS=1 to rewrite it):\n%s", wireSnapshot, buf.String())
	}
}
