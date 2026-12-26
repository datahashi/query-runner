package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/snowflakedb/gosnowflake/v2"
	"google.golang.org/api/googleapi"
)

type dbOpener func(ctx context.Context, engine, dsn string, maxConns int, mode EgressMode, allowPrivate bool) (*sql.DB, error)

type request struct {
	Op           string `json:"op"`
	ID           uint64 `json:"id,omitempty"`
	Engine       string `json:"engine,omitempty"`
	DSN          string `json:"dsn,omitempty"`
	MaxConns     int    `json:"max_conns,omitempty"`
	Egress       string `json:"egress,omitempty"`
	AllowPrivate bool   `json:"allow_private,omitempty"`
	SQL          string `json:"sql,omitempty"`
	Args         []any  `json:"args,omitempty"`
	MaxRows      int    `json:"max_rows,omitempty"`
	TimeoutMS    int64  `json:"timeout_ms,omitempty"`
}

type columnMsg struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type donePayload struct {
	Rows         int   `json:"rows"`
	Truncated    bool  `json:"truncated"`
	BytesScanned int64 `json:"bytes_scanned"`
}

// errorPayload is what the driver said about a failure: "timeout", "argument" when the request's
// args do not fit the statement, or "driver" with the SQLSTATE or BigQuery reason when the
// driver gave one. The runner decides from these facts,
// by the rules it applies to every engine, whether the statement or the connection failed.
type errorPayload struct {
	Class    string `json:"class"`
	SQLState string `json:"sqlstate,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Detail   string `json:"detail"`
}

type openReply struct {
	Op     string `json:"op"`
	Class  string `json:"class,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type streamReply struct {
	ID      uint64        `json:"id"`
	Columns []columnMsg   `json:"columns,omitempty"`
	Row     []any         `json:"row,omitempty"`
	Done    *donePayload  `json:"done,omitempty"`
	Error   *errorPayload `json:"error,omitempty"`
}

type ndjsonWriter struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func newNDJSONWriter(w io.Writer) *ndjsonWriter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &ndjsonWriter{enc: enc}
}

func (w *ndjsonWriter) write(v any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enc.Encode(v)
}

func main() {
	protoOut := os.Stdout
	os.Stdout = os.Stderr
	if err := run(context.Background(), os.Stdin, protoOut, openDB); err != nil {
		os.Exit(1)
	}
}

func run(ctx context.Context, in io.Reader, out io.Writer, opener dbOpener) error {
	reader := bufio.NewReader(in)
	writer := newNDJSONWriter(out)

	line, err := readLine(reader)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}

	var openReq request
	if err := json.Unmarshal(line, &openReq); err != nil || openReq.Op != "open" {
		_ = writer.write(openReply{
			Op:     "open_error",
			Class:  "unreachable",
			Detail: "first message must be an open request",
		})
		return nil
	}

	secrets := dsnSecrets(openReq.DSN)
	mode, err := ParseEgressMode(openReq.Egress)
	if err != nil {
		_ = writer.write(openReply{
			Op:     "open_error",
			Class:  "unreachable",
			Detail: scrubSecrets(err.Error(), secrets),
		})
		return nil
	}

	db, err := opener(ctx, openReq.Engine, openReq.DSN, openReq.MaxConns, mode, openReq.AllowPrivate)
	if err != nil {
		_ = writer.write(openReply{
			Op:     "open_error",
			Class:  "unreachable",
			Detail: scrubSecrets(err.Error(), secrets),
		})
		return nil
	}
	defer func() { _ = db.Close() }()

	if err := writer.write(openReply{Op: "opened"}); err != nil {
		return err
	}

	var (
		cancelsMu sync.Mutex
		cancels   = make(map[uint64]context.CancelFunc)
		wg        sync.WaitGroup
	)

	registerCancel := func(id uint64, cancel context.CancelFunc) {
		cancelsMu.Lock()
		cancels[id] = cancel
		cancelsMu.Unlock()
	}

	removeCancel := func(id uint64) {
		cancelsMu.Lock()
		delete(cancels, id)
		cancelsMu.Unlock()
	}

	cancelOne := func(id uint64) {
		cancelsMu.Lock()
		c := cancels[id]
		cancelsMu.Unlock()
		if c != nil {
			c()
		}
	}

	cancelAll := func() {
		cancelsMu.Lock()
		for _, c := range cancels {
			c()
		}
		cancelsMu.Unlock()
	}

	for {
		line, err := readLine(reader)
		if err != nil {
			cancelAll()
			wg.Wait()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		req, err := decodeRequest(line)
		if err != nil {
			// WHY: a skipped line would leave the runner waiting until its deadline.
			_ = writer.write(streamReply{ID: requestID(line), Error: &errorPayload{
				Class:  "driver",
				Detail: "the request could not be decoded",
			}})
			continue
		}

		switch req.Op {
		case "query":
			wg.Add(1)
			go func(r request) {
				defer wg.Done()
				var qctx context.Context
				var cancel context.CancelFunc
				if r.TimeoutMS > 0 {
					qctx, cancel = context.WithTimeout(ctx, time.Duration(r.TimeoutMS)*time.Millisecond)
				} else {
					qctx, cancel = context.WithCancel(ctx)
				}
				registerCancel(r.ID, cancel)
				defer func() {
					removeCancel(r.ID)
					cancel()
				}()
				handleQuery(qctx, db, r, writer, secrets)
			}(req)

		case "ping":
			wg.Add(1)
			go func(r request) {
				defer wg.Done()
				pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				registerCancel(r.ID, cancel)
				defer func() {
					removeCancel(r.ID)
					cancel()
				}()
				if err := db.PingContext(pctx); err != nil {
					failure := classifyError(pctx, err, secrets)
					_ = writer.write(streamReply{ID: r.ID, Error: &failure})
					return
				}
				_ = writer.write(streamReply{
					ID:   r.ID,
					Done: &donePayload{},
				})
			}(req)

		case "cancel":
			cancelOne(req.ID)

		case "close":
			cancelAll()
			wg.Wait()
			return nil
		}
	}
}

func handleQuery(ctx context.Context, db *sql.DB, req request, writer *ndjsonWriter, secrets []string) {
	maxRows := max(req.MaxRows, 1)
	rows, err := db.QueryContext(ctx, req.SQL, req.Args...)
	if err != nil {
		failure := classifyError(ctx, err, secrets)
		_ = writer.write(streamReply{ID: req.ID, Error: &failure})
		return
	}
	defer func() { _ = rows.Close() }()

	names, err := rows.Columns()
	if err != nil {
		failure := classifyError(ctx, err, secrets)
		_ = writer.write(streamReply{ID: req.ID, Error: &failure})
		return
	}
	types, _ := rows.ColumnTypes()
	cols := make([]columnMsg, len(names))
	for i, c := range names {
		t := "unknown"
		if i < len(types) && types[i] != nil {
			t = types[i].DatabaseTypeName()
		}
		cols[i] = columnMsg{Name: c, Type: t}
	}
	if err := writer.write(streamReply{ID: req.ID, Columns: cols}); err != nil {
		return
	}

	dest := make([]any, len(names))
	ptrs := make([]any, len(names))
	for i := range dest {
		ptrs[i] = &dest[i]
	}
	textCols := textColumnFlags(types)
	rowCount := 0
	truncated := false

	for rows.Next() {
		if rowCount >= maxRows {
			truncated = true
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			failure := classifyError(ctx, err, secrets)
			_ = writer.write(streamReply{ID: req.ID, Error: &failure})
			return
		}
		normalized := normalizeSQLRow(dest, textCols)
		if err := writer.write(streamReply{ID: req.ID, Row: normalized}); err != nil {
			// WHY: without a terminal line the runner would wait for this query until its deadline.
			_ = writer.write(streamReply{ID: req.ID, Error: &errorPayload{
				Class:  "driver",
				Detail: "a row could not be written: " + err.Error(),
			}})
			return
		}
		rowCount++
	}
	if err := rows.Err(); err != nil {
		failure := classifyError(ctx, err, secrets)
		_ = writer.write(streamReply{ID: req.ID, Error: &failure})
		return
	}
	_ = writer.write(streamReply{
		ID: req.ID,
		Done: &donePayload{
			Rows:         rowCount,
			Truncated:    truncated,
			BytesScanned: 0,
		},
	})
}

func classifyError(ctx context.Context, err error, secrets []string) errorPayload {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return errorPayload{Class: "timeout", Detail: "timeout"}
	}
	out := errorPayload{Class: "driver", Detail: scrubSecrets(err.Error(), secrets)}
	if isArgumentError(err.Error()) {
		out.Class = "argument"
		return out
	}
	var (
		snowflake *gosnowflake.SnowflakeError
		stated    sqlStater
		google    *googleapi.Error
	)
	switch {
	case errors.As(err, &snowflake):
		out.SQLState = snowflake.SQLState
	case errors.As(err, &stated):
		out.SQLState = stated.SqlState()
	case errors.As(err, &google) && len(google.Errors) > 0:
		out.Reason = google.Errors[0].Reason
	}
	return out
}

// isArgumentError recognises database/sql's own refusal of the request's arguments, which it
// reports only as text.
func isArgumentError(message string) bool {
	if strings.HasPrefix(message, "sql: converting argument ") {
		return true
	}
	return strings.HasPrefix(message, "sql: expected ") && strings.Contains(message, " arguments, got ")
}

// sqlStater is the SQLSTATE accessor of a Databricks execution error.
type sqlStater interface{ SqlState() string }

func readLine(r *bufio.Reader) ([]byte, error) {
	for {
		line, err := r.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			return trimmed, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// textColumnFlags reports, per column, whether a []byte cell is text.
// A nil type, or a type name isBinaryType accepts, is false: those cells stay base64.
func textColumnFlags(types []*sql.ColumnType) []bool {
	flags := make([]bool, len(types))
	for i, ct := range types {
		if ct == nil {
			continue
		}
		name := ct.DatabaseTypeName()
		flags[i] = name != "" && !isBinaryType(name)
	}
	return flags
}

func normalizeSQLRow(dest []any, textCols []bool) []any {
	out := make([]any, len(dest))
	for i, v := range dest {
		switch t := v.(type) {
		case nil:
			out[i] = nil
		case []byte:
			if i < len(textCols) && textCols[i] {
				out[i] = string(t)
			} else {
				out[i] = base64.StdEncoding.EncodeToString(t)
			}
		case time.Time:
			out[i] = t.UTC().Format(time.RFC3339Nano)
		case float64:
			out[i] = floatCell(t)
		case float32:
			out[i] = floatCell(float64(t))
		default:
			out[i] = t
		}
	}
	return out
}

// floatCell keeps a non-finite float as text, which JSON numbers cannot hold. The runner
// encodes it as it encodes the same value from its native drivers.
func floatCell(f float64) any {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return f
}

func isBinaryType(typeName string) bool {
	upper := strings.ToUpper(typeName)
	return strings.Contains(upper, "BLOB") ||
		strings.Contains(upper, "BINARY") ||
		strings.Contains(upper, "BYTEA") ||
		strings.Contains(upper, "RAW") ||
		strings.Contains(upper, "BYTES")
}

func dsnSecrets(dsn string) []string {
	var secrets []string
	if dsn != "" {
		secrets = append(secrets, dsn)
	}
	rest := dsn
	if _, after, ok := strings.Cut(dsn, "://"); ok {
		rest = after
	}
	if userinfo, _, ok := strings.Cut(rest, "@"); ok && userinfo != "" {
		secrets = append(secrets, userinfo)
		if _, pass, ok := strings.Cut(userinfo, ":"); ok && pass != "" {
			secrets = append(secrets, pass)
			if dec, err := url.QueryUnescape(pass); err == nil && dec != "" && dec != pass {
				secrets = append(secrets, dec)
			}
		}
	}
	if _, query, ok := strings.Cut(dsn, "?"); ok {
		for _, pair := range strings.Split(query, "&") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || v == "" {
				continue
			}
			switch k {
			case "credJSON", "privateKey", "passcode", "token":
				secrets = append(secrets, v)
			}
		}
	}
	return secrets
}

func scrubSecrets(text string, secrets []string) string {
	out := text
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			out = strings.ReplaceAll(out, s, "[redacted]")
		}
	}
	return out
}
