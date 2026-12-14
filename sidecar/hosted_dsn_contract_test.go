package main

// The DSNs a hosted configuration holds for the engines this sidecar opens, recorded in
// testdata/snapshots/contracts/hosted_dsns.json. Each one is read by the real driver, or the
// sidecar's own reader, and must give back every field that was put in.

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/snowflakedb/gosnowflake/v2"
	"github.com/viant/bigquery"
)

type hostedDSNCase struct {
	Name   string         `json:"name"`
	Engine string         `json:"engine"`
	DSN    string         `json:"dsn"`
	Expect map[string]any `json:"expect"`
}

func hostedDSNCases(t *testing.T) []hostedDSNCase {
	t.Helper()
	raw, err := os.ReadFile("../testdata/snapshots/contracts/hosted_dsns.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []hostedDSNCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no recorded DSNs")
	}
	return doc.Cases
}

// readBack is what the sidecar reads out of a DSN, field by field, in the names the record uses.
func readBack(t *testing.T, c hostedDSNCase) map[string]any {
	t.Helper()
	switch c.Engine {
	case "snowflake":
		cfg, err := gosnowflake.ParseDSN(c.DSN)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got := map[string]any{
			"user": cfg.User, "password": cfg.Password, "account": cfg.Account, "host": cfg.Host,
			"port": float64(cfg.Port), "database": cfg.Database, "schema": cfg.Schema,
			"role": cfg.Role, "warehouse": cfg.Warehouse, "authenticator": cfg.Authenticator.String(),
		}
		if cfg.PrivateKey != nil {
			der, err := x509.MarshalPKCS8PrivateKey(cfg.PrivateKey)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			got["private_key_pkcs8"] = base64.StdEncoding.EncodeToString(der)
		}
		if _, err := openRestricted("snowflake", c.DSN, NewGuard(EgressPublicOnly, false)); err != nil {
			t.Fatalf("%s: public_only open refuses the DSN: %v", c.Name, err)
		}
		return got
	case "bigquery":
		cfg, err := bigquery.ParseDSN(c.DSN)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if err := checkBigQueryDSN(c.DSN); err != nil {
			t.Fatalf("%s: the public_only pin refuses the DSN: %v", c.Name, err)
		}
		return map[string]any{
			"project": cfg.ProjectID, "location": cfg.Location, "dataset": cfg.DatasetID,
			"credentials": string(cfg.CredentialJSON),
		}
	case "databricks":
		d, err := parseDatabricksDSN(c.DSN)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if _, err := databricksConnector(c.DSN, NewGuard(EgressPublicOnly, false)); err != nil {
			t.Fatalf("%s: the connector refuses the DSN: %v", c.Name, err)
		}
		return map[string]any{
			"token": d.token, "host": d.host, "port": float64(d.port), "http_path": d.httpPath,
			"catalog": d.catalog, "schema": d.schema,
		}
	}
	t.Fatalf("%s: no reader for engine %q", c.Name, c.Engine)
	return nil
}

func TestHostedDSNsReadBackAsRecorded(t *testing.T) {
	for _, c := range hostedDSNCases(t) {
		got := readBack(t, c)
		for field, want := range c.Expect {
			if got[field] != want {
				t.Errorf("%s: %s is %#v, the writer wrote %#v", c.Name, field, got[field], want)
			}
		}
		for field := range got {
			if _, ok := c.Expect[field]; !ok {
				t.Errorf("%s: %s is read but not recorded", c.Name, field)
			}
		}
	}
}
