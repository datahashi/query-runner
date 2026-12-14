package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	dbsql "github.com/databricks/databricks-sql-go"
	dblogger "github.com/databricks/databricks-sql-go/logger"
	"github.com/snowflakedb/gosnowflake/v2"
	_ "github.com/viant/bigquery"
)

const defaultMaxConns = 10

func init() {
	// WHY: keep third-party driver logs from ever writing DSNs, hosts, or tokens to stderr.
	logger := gosnowflake.GetLogger()
	logger.SetOutput(io.Discard)
	_ = logger.SetLogLevel("fatal")
	dblogger.SetLogOutput(io.Discard)
	_ = dblogger.SetLogLevel("disabled")
}

func driverFor(engine string) (string, bool) {
	switch engine {
	case "snowflake", "bigquery", "databricks":
		return engine, true
	default:
		return "", false
	}
}

func openDB(ctx context.Context, engine, dsn string, maxConns int, mode EgressMode, allowPrivate bool) (*sql.DB, error) {
	driverName, ok := driverFor(engine)
	if !ok {
		return nil, fmt.Errorf("unsupported sidecar engine %q", engine)
	}
	var (
		db  *sql.DB
		err error
	)
	g := NewGuard(mode, allowPrivate)
	if g.Restricted() {
		db, err = openRestricted(engine, dsn, g)
	} else {
		db, err = sql.Open(driverName, dsn)
	}
	if err != nil {
		return nil, err
	}
	conns := defaultMaxConns
	if maxConns > 0 {
		conns = maxConns
	}
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(min(conns, max(1, conns/4)))
	db.SetConnMaxLifetime(time.Hour)

	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// openRestricted opens a sidecar database/sql engine so every socket goes through g.
// Each driver gets its own hook; an engine without one is refused, never opened unguarded.
func openRestricted(engine, dsn string, g *Guard) (*sql.DB, error) {
	switch engine {
	case "snowflake":
		cfg, err := gosnowflake.ParseDSN(dsn)
		if err != nil {
			return nil, err
		}
		cfg.Transporter = g.Transport()
		return sql.OpenDB(gosnowflake.NewConnector(gosnowflake.SnowflakeDriver{}, *cfg)), nil
	case "databricks":
		c, err := databricksConnector(dsn, g)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(c), nil
	case "bigquery":
		// WHY: the Google client builds its own transport and takes no dialer; its hosts are fixed
		// by the library, so the only way to redirect it is the DSN. Pin the DSN instead.
		if err := checkBigQueryDSN(dsn); err != nil {
			return nil, err
		}
		return sql.Open("bigquery", dsn)
	}
	return nil, fmt.Errorf("engine %q has no public_only egress hook", engine)
}

// databricksDSN is what the connector is built from.
type databricksDSN struct {
	host, httpPath, token, catalog, schema string
	port                                   int
}

// parseDatabricksDSN reads the DSN shape the control plane writes
// (token:<pat>@host:port/<http path>?catalog=C&schema=S) and refuses anything else.
func parseDatabricksDSN(dsn string) (databricksDSN, error) {
	u, err := url.Parse("https://" + strings.TrimPrefix(dsn, "https://"))
	if err != nil {
		return databricksDSN{}, err
	}
	pat, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	if u.User.Username() != "token" || pat == "" || u.Hostname() == "" || err != nil {
		return databricksDSN{}, errors.New("databricks: dsn must be token:<pat>@host:port/<http path>")
	}
	q := u.Query()
	for k := range q {
		if k != "catalog" && k != "schema" {
			return databricksDSN{}, fmt.Errorf("databricks: dsn parameter %q is not allowed under public_only egress", k)
		}
	}
	return databricksDSN{
		host: u.Hostname(), port: port, httpPath: u.Path, token: pat,
		catalog: q.Get("catalog"), schema: q.Get("schema"),
	}, nil
}

func databricksConnector(dsn string, g *Guard) (driver.Connector, error) {
	d, err := parseDatabricksDSN(dsn)
	if err != nil {
		return nil, err
	}
	return dbsql.NewConnector(
		dbsql.WithServerHostname(d.host),
		dbsql.WithPort(d.port),
		dbsql.WithHTTPPath(d.httpPath),
		dbsql.WithAccessToken(d.token),
		dbsql.WithInitialNamespace(d.catalog, d.schema),
		dbsql.WithTransport(g.Transport()),
	)
}

var allowedBigQueryParams = map[string]bool{"credJSON": true, "app": true, "priority": true}

const googleTokenURI = "https://oauth2.googleapis.com/token"

// checkBigQueryDSN accepts only a service-account JSON that signs for Google's own token endpoint.
// Errors name the field, never its value.
func checkBigQueryDSN(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "bigquery" {
		return errors.New("bigquery: malformed dsn")
	}
	for k := range u.Query() {
		if !allowedBigQueryParams[k] {
			return fmt.Errorf("bigquery: dsn parameter %q is not allowed under public_only egress", k)
		}
	}
	raw := u.Query().Get("credJSON")
	if raw == "" {
		return errors.New("bigquery: credJSON is required")
	}
	// The driver tries URL-safe base64 first and falls back to the raw text.
	body := []byte(raw)
	if dec, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
		body = dec
	}
	var cred struct {
		Type           string `json:"type"`
		TokenURI       string `json:"token_uri"`
		UniverseDomain string `json:"universe_domain"`
	}
	if err := json.Unmarshal(body, &cred); err != nil {
		return errors.New("bigquery: credJSON is not valid JSON")
	}
	switch {
	case cred.Type != "service_account":
		return errors.New(`bigquery: credJSON type must be "service_account"`)
	case cred.TokenURI != googleTokenURI:
		return errors.New("bigquery: credJSON token_uri is not Google's")
	case cred.UniverseDomain != "" && cred.UniverseDomain != "googleapis.com":
		return errors.New("bigquery: credJSON universe_domain is not googleapis.com")
	}
	return nil
}
