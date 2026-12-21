// Package clientip derives the caller's network address for rate-limit keys
// and audit rows. It is the only place that decides which hop to believe.
package clientip

import (
	"net/http"
	"net/netip"
	"strings"
)

// From returns the address of the peer that connected to the trusted edge,
// or "" when none can be established.
//
// The source of truth is r.RemoteAddr. In Lambda the adapter
// (aws-lambda-go-api-proxy, core/requestv2.go) sets it to API Gateway's
// requestContext.http.sourceIp, which the gateway takes from the connection
// and the caller cannot influence. Locally net/http sets it to the socket
// peer.
//
// X-Forwarded-For is consulted only when RemoteAddr holds no address, and
// then only its last value: a gateway appends the address it saw to whatever
// the caller sent, so every earlier value is caller-supplied. A last value
// that is not an address yields "" rather than falling back to an earlier one.
func From(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip, ok := parseRemoteAddr(r.RemoteAddr); ok {
		return ip
	}
	// The adapter splits a comma-joined header into separate values, a plain
	// server keeps one line per header; joining covers both.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	if ip, ok := parseAddr(hops[len(hops)-1]); ok {
		return ip
	}
	return ""
}

// parseRemoteAddr accepts "ip:port" (net/http), a bare ip (the Lambda
// adapter) and a bracketed IPv6 address without a port.
func parseRemoteAddr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return canonical(ap.Addr()), true
	}
	if len(s) > 1 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	return parseAddr(s)
}

func parseAddr(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return canonical(a), true
}

// canonical gives one spelling per address, so the same peer always maps to
// the same rate-limit key: no zone, and IPv4-mapped IPv6 as plain IPv4.
func canonical(a netip.Addr) string {
	return a.WithZone("").Unmap().String()
}
