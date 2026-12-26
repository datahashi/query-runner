package main

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"
)

// session runs the sidecar over pipes and opens it.
func session(t *testing.T) (*bufio.Reader, *io.PipeWriter) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		_ = run(context.Background(), inR, outW, fakeOpener)
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outR.Close()
	})
	reader := bufio.NewReader(outR)
	writeJSON(t, inW, map[string]any{"op": "open", "engine": "snowflake", "dsn": "args"})
	if opened := readJSON(t, reader); opened["op"] != "opened" {
		t.Fatalf("expected opened, got %+v", opened)
	}
	return reader, inW
}

// send writes one request line exactly as given: a Go value would lose the digits under test.
func send(t *testing.T, w io.Writer, line string) {
	t.Helper()
	if _, err := io.WriteString(w, line+"\n"); err != nil {
		t.Fatal(err)
	}
}

func TestNumberArgumentsAreBoundWithoutLoss(t *testing.T) {
	reader, in := session(t)
	send(t, in, `{"op":"query","id":1,"sql":"ARG_TYPES","max_rows":20,"args":[`+
		`7,-9223372036854775808,9007199254740993,0.5,0.1,2e3,`+
		`12345678901234567890.5,18446744073709551616,1e400,1e-400]}`)
	_ = readWireLine(t, reader) // columns
	want := []string{
		"int64 7",
		"int64 -9223372036854775808",
		"int64 9007199254740993",
		"float64 0.5",
		"float64 0.1",
		"float64 2000",
		"string 12345678901234567890.5",
		"string 18446744073709551616",
		"string 1e400",
		"string 1e-400",
	}
	for _, expected := range want {
		row, ok := readWireLine(t, reader)["row"].([]any)
		if !ok || row[0] != expected {
			t.Fatalf("bound %#v, want %q", row, expected)
		}
	}
}

func TestARequestThatCannotBeDecodedIsAnswered(t *testing.T) {
	reader, in := session(t)
	// WHY: a sidecar that skips the bad line answers the ping first, so the test fails instead of
	// hanging. Both lines go in one write: the pipes are unbuffered, so a second write would wait
	// for the sidecar while the sidecar waits for its reply to be read.
	send(t, in, `{"op":"query","id":9,"sql":"SELECT ?","max_rows":"many"}`+"\n"+`{"op":"ping","id":10}`)
	reply := readJSON(t, reader)
	if reply["id"] != float64(9) || reply["error"] == nil {
		t.Fatalf("expected an error for request 9, got %+v", reply)
	}
}

func TestAnArgumentTheDriverCannotBindIsTheCallersError(t *testing.T) {
	reader, in := session(t)
	send(t, in, `{"op":"query","id":2,"sql":"SELECT ?","max_rows":5,"args":[[1,2]]}`)
	failure, ok := readJSON(t, reader)["error"].(map[string]any)
	if !ok || failure["class"] != "argument" {
		t.Fatalf("expected an argument error, got %+v", failure)
	}
}

func TestAWrongArgumentCountIsTheCallersError(t *testing.T) {
	failure := classifyError(context.Background(), errorString("sql: expected 2 arguments, got 1"), nil)
	if failure.Class != "argument" || !strings.Contains(failure.Detail, "expected 2") {
		t.Fatalf("expected an argument error, got %+v", failure)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
