package main

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
)

// TestEgressAddressesMatchTheRegistry reads the IANA-derived address list the runner also
// reads, and checks IsPublic against every entry.
func TestEgressAddressesMatchTheRegistry(t *testing.T) {
	raw, err := os.ReadFile("../testdata/snapshots/contracts/egress_addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Addresses []struct {
			IP     string `json:"ip"`
			Public bool   `json:"public"`
			Block  string `json:"block"`
		} `json:"addresses"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	var wrong []string
	for _, entry := range list.Addresses {
		ip := net.ParseIP(entry.IP)
		if ip == nil {
			t.Fatalf("%s does not parse", entry.IP)
		}
		if IsPublic(ip) != entry.Public {
			wrong = append(wrong, entry.IP+" ("+entry.Block+")")
		}
	}
	if len(wrong) > 0 {
		t.Fatalf("judged against the registry:\n%s", strings.Join(wrong, "\n"))
	}
}
