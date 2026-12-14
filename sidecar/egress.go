package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// EgressMode is a warehouse's egress rule.
type EgressMode string

const (
	EgressAny        EgressMode = "any"
	EgressPublicOnly EgressMode = "public_only"
)

// ParseEgressMode maps a wire value to an EgressMode. "" is EgressAny.
func ParseEgressMode(s string) (EgressMode, error) {
	switch EgressMode(s) {
	case "", EgressAny:
		return EgressAny, nil
	case EgressPublicOnly:
		return EgressPublicOnly, nil
	}
	return "", fmt.Errorf("egress %q: want any or public_only", s)
}

const dialTimeout = 10 * time.Second

// Guard dials and builds HTTP transports under one EgressMode.
// The private-egress override comes exclusively from the open message's
// allow_private field and never from the process environment.
type Guard struct {
	dialer     *net.Dialer
	restricted bool
}

// NewGuard returns a Guard for mode and allowPrivate.
func NewGuard(mode EgressMode, allowPrivate bool) *Guard {
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	restricted := mode == EgressPublicOnly && !allowPrivate
	if restricted {
		d.Control = refuseNonPublic
	}
	return &Guard{dialer: d, restricted: restricted}
}

// Restricted reports whether g refuses non-public addresses.
func (g *Guard) Restricted() bool { return g.restricted }

// DialContext dials addr through g.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return g.dialer.DialContext(ctx, network, addr)
}

// Transport returns an HTTP transport that dials through g and never uses a proxy.
func (g *Guard) Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = g.DialContext
	// WHY: a proxy from the environment would hide the real destination from the dial check.
	t.Proxy = nil
	return t
}

func refuseNonPublic(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("egress blocked: bad address %q", address)
	}
	if ip := net.ParseIP(host); ip == nil || !IsPublic(ip) {
		return fmt.Errorf("egress blocked: %s is a non-public address", host)
	}
	return nil
}

var nonPublic = mustCIDRs(
	"0.0.0.0/8",       // "this network"
	"100.64.0.0/10",   // carrier-grade NAT
	"192.0.0.0/24",    // IETF protocol assignments
	"198.18.0.0/15",   // benchmarking
	"240.0.0.0/4",     // reserved, incl. broadcast
	"192.0.2.0/24",    // documentation (RFC 5737)
	"198.51.100.0/24", // documentation (RFC 5737)
	"203.0.113.0/24",  // documentation (RFC 5737)
	"::/96",           // retired IPv4-compatible form
	"100::/64",        // discard-only (RFC 6666)
	"64:ff9b:1::/48",  // local-use NAT64 (RFC 8215): operator-defined mapping
	"2001::/32",       // Teredo
	"2001:2::/48",     // benchmarking (RFC 5180)
	"2001:db8::/32",   // documentation (RFC 3849)
	"2002::/16",       // 6to4: embeds an IPv4 address
	"3fff::/20",       // documentation (RFC 9637)
	"5f00::/16",       // SRv6 SIDs (RFC 9602)
	"fec0::/10",       // deprecated site-local (RFC 3879)
)

// embedding holds the IPv6 prefixes that carry an IPv4 address in their last four bytes:
// well-known NAT64 (RFC 6052) and SIIT (RFC 2765). Such an address is judged by that IPv4
// address.
var embedding = mustCIDRs("64:ff9b::/96", "::ffff:0:0:0/96")

func embeddedIPv4(ip net.IP) net.IP {
	v6 := ip.To16()
	if v6 == nil {
		return nil
	}
	for _, n := range embedding {
		if n.Contains(v6) {
			return net.IPv4(v6[12], v6[13], v6[14], v6[15]).To4()
		}
	}
	return nil
}

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, len(cidrs))
	for i, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out[i] = n
	}
	return out
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if v4 := embeddedIPv4(ip); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	for _, n := range nonPublic {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}
