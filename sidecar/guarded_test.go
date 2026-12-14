package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func loopbackListener(t *testing.T) (port string, accepted *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted = &atomic.Int32{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, accepted
}

func bqDSN(params, cred string) string {
	return "bigquery://proj/ds?credJSON=" + base64.RawURLEncoding.EncodeToString([]byte(cred)) + params
}

const goodBQCred = `{"type":"service_account","client_email":"a@b.iam.gserviceaccount.com","token_uri":"https://oauth2.googleapis.com/token"}`

func TestCheckBigQueryDSN(t *testing.T) {
	cases := []struct {
		name string
		dsn  string
		bad  string
	}{
		{"good", bqDSN("", goodBQCred), ""},
		{"good with priority", bqDSN("&priority=batch", goodBQCred), ""},
		{"endpoint", bqDSN("&endpoint=http://169.254.169.254", goodBQCred), "endpoint"},
		{"credURL", bqDSN("&credURL=file:///etc/passwd", goodBQCred), "credURL"},
		{"credID", bqDSN("&credID=x", goodBQCred), "credID"},
		{"api key", bqDSN("&apiKey=k", goodBQCred), "apiKey"},
		{"ua", bqDSN("&ua=http://x", goodBQCred), "ua"},
		{"no credJSON", "bigquery://proj/ds", "credJSON"},
		{"wrong type", bqDSN("", `{"type":"authorized_user","token_uri":"https://oauth2.googleapis.com/token"}`), "service_account"},
		{"foreign token_uri", bqDSN("", `{"type":"service_account","token_uri":"http://10.0.0.1/token"}`), "token_uri"},
		{"foreign universe", bqDSN("", `{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","universe_domain":"evil.test"}`), "universe_domain"},
		{"not json", bqDSN("", "nope"), "credJSON"},
	}
	for _, c := range cases {
		err := checkBigQueryDSN(c.dsn)
		switch {
		case c.bad == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.bad != "" && (err == nil || !strings.Contains(err.Error(), c.bad)):
			t.Errorf("%s: err = %v, want mention of %q", c.name, err, c.bad)
		case err != nil && strings.Contains(err.Error(), "service_account\"") && strings.Contains(err.Error(), "client_email"):
			t.Errorf("%s: error leaks credential", c.name)
		}
	}
}

func TestOpenBackend_BigQueryPublicOnlyRejectsEndpointBeforeDialing(t *testing.T) {
	port, accepted := loopbackListener(t)
	dsn := bqDSN(fmt.Sprintf("&endpoint=http://127.0.0.1:%s", port), goodBQCred)
	if _, err := openDB(context.Background(), "bigquery", dsn, 1, EgressPublicOnly, false); err == nil {
		t.Fatal("want error")
	}
	time.Sleep(100 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatal("sidecar dialed the endpoint")
	}
}

func TestOpenDB_SnowflakeAndDatabricksPublicOnlyNeverConnectToLoopback(t *testing.T) {
	for _, engine := range []string{"snowflake", "databricks"} {
		t.Run(engine, func(t *testing.T) {
			dsnFor := func(port string) string {
				if engine == "snowflake" {
					return "u:p@127.0.0.1:" + port + "/db?account=acct&protocol=http&loginTimeout=2&maxRetryCount=1"
				}
				return "token:dapi@127.0.0.1:" + port + "/sql/1.0/warehouses/w"
			}

			// Positive control: allowPrivate lifts public_only and attempts the dial.
			openPort, openSeen := loopbackListener(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if db, err := openDB(ctx, engine, dsnFor(openPort), 1, EgressPublicOnly, true); err == nil {
				_ = db.Close()
			}
			deadline := time.Now().Add(3 * time.Second)
			for openSeen.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(30 * time.Millisecond)
			}
			if openSeen.Load() == 0 {
				t.Fatalf("%s: allowPrivate=true did not reach loopback listener", engine)
			}

			// Restricted: public_only without allowPrivate never dials loopback.
			port, seen := loopbackListener(t)
			ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel2()
			if db, err := openDB(ctx2, engine, dsnFor(port), 1, EgressPublicOnly, false); err == nil {
				_ = db.Close()
				t.Fatalf("%s: public_only open to loopback succeeded", engine)
			}
			time.Sleep(100 * time.Millisecond)
			if got := seen.Load(); got != 0 {
				t.Fatalf("%s: listener saw %d connection(s) under public_only, want 0", engine, got)
			}
		})
	}
}
