package clientip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/awslabs/aws-lambda-go-api-proxy/httpadapter"
)

func TestFrom(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		xff        []string // one entry per header line
		want       string
	}{
		// RemoteAddr is the source of truth.
		{"local listener, no header", "192.0.2.10:54321", nil, "192.0.2.10"},
		{"bare address from the adapter", "198.51.100.7", nil, "198.51.100.7"},
		{"spoofed first value is ignored", "198.51.100.7", []string{"1.2.3.4, 198.51.100.7"}, "198.51.100.7"},
		{"spoofed only value is ignored", "198.51.100.7", []string{"1.2.3.4"}, "198.51.100.7"},
		{"spoofed values split across lines are ignored", "198.51.100.7", []string{"1.2.3.4", "5.6.7.8"}, "198.51.100.7"},
		{"local listener ignores the header", "127.0.0.1:4400", []string{"203.0.113.9"}, "127.0.0.1"},
		{"IPv6 with port", "[2001:db8::1]:443", nil, "2001:db8::1"},
		{"bare IPv6", "2001:db8::1", nil, "2001:db8::1"},
		{"bracketed IPv6 without port", "[2001:db8::1]", nil, "2001:db8::1"},
		{"IPv6 is written one way", "2001:0DB8:0000:0000:0000:0000:0000:0001", nil, "2001:db8::1"},
		{"IPv6 zone is dropped", "[fe80::1%en0]:8080", nil, "fe80::1"},
		{"IPv4-mapped IPv6 becomes IPv4", "[::ffff:192.0.2.10]:1234", nil, "192.0.2.10"},
		{"whitespace around RemoteAddr", " 198.51.100.7 ", nil, "198.51.100.7"},

		// No usable RemoteAddr: only the last forwarded value counts.
		{"single value", "", []string{"203.0.113.9"}, "203.0.113.9"},
		{"last of several values", "", []string{"1.2.3.4, 10.0.0.1, 203.0.113.9"}, "203.0.113.9"},
		{"values with untidy whitespace", "", []string{"  1.2.3.4 ,10.0.0.1,\t203.0.113.9  "}, "203.0.113.9"},
		{"last of several header lines", "", []string{"1.2.3.4", "10.0.0.1, 203.0.113.9"}, "203.0.113.9"},
		{"IPv6 last value", "", []string{"1.2.3.4, 2001:db8::2"}, "2001:db8::2"},
		{"malformed RemoteAddr falls back to the last value", "not-an-address", []string{"1.2.3.4, 203.0.113.9"}, "203.0.113.9"},

		// Malformed input never yields a caller-chosen string.
		{"nothing at all", "", nil, ""},
		{"malformed RemoteAddr, no header", "not-an-address", nil, ""},
		{"hostname in RemoteAddr", "example.com:80", nil, ""},
		{"port only", ":8080", nil, ""},
		{"malformed last value does not fall back to an earlier one", "", []string{"1.2.3.4, garbage"}, ""},
		{"trailing comma", "", []string{"1.2.3.4,"}, ""},
		{"empty header", "", []string{""}, ""},
		{"only commas", "", []string{" , , "}, ""},
		{"last value with a port", "", []string{"1.2.3.4, 203.0.113.9:443"}, ""},
		{"text injected as an address", "", []string{"203.0.113.9 action=owner.login"}, ""},
		{"out of range octet", "", []string{"256.1.1.1"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := From(r); got != tt.want {
				t.Fatalf("From(RemoteAddr=%q, X-Forwarded-For=%q) = %q, want %q", tt.remoteAddr, tt.xff, got, tt.want)
			}
		})
	}
}

func TestFromNilRequest(t *testing.T) {
	if got := From(nil); got != "" {
		t.Fatalf("From(nil) = %q, want empty", got)
	}
}

// TestFromThroughLambdaAdapter runs API Gateway HTTP API (payload v2) events
// through the same adapter cmd/api uses, so the test fails if a library
// upgrade stops carrying requestContext.http.sourceIp in RemoteAddr.
func TestFromThroughLambdaAdapter(t *testing.T) {
	tests := []struct {
		name     string
		sourceIP string
		xff      string // as the gateway delivers it: one comma-joined value
		want     string
	}{
		{"caller sent no header", "198.51.100.7", "198.51.100.7", "198.51.100.7"},
		{"caller sent a forged header", "198.51.100.7", "1.2.3.4, 198.51.100.7", "198.51.100.7"},
		{"caller forged several values", "198.51.100.7", "1.2.3.4,5.6.7.8, 198.51.100.7", "198.51.100.7"},
		{"IPv6 caller", "2001:db8::1", "1.2.3.4, 2001:db8::1", "2001:db8::1"},
		{"event without a source address uses the appended value", "", "1.2.3.4, 198.51.100.7", "198.51.100.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			adapter := httpadapter.NewV2(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = From(r)
				w.WriteHeader(http.StatusNoContent)
			}))
			ev := events.APIGatewayV2HTTPRequest{
				Version: "2.0",
				RawPath: "/health",
				Headers: map[string]string{"x-forwarded-for": tt.xff},
				RequestContext: events.APIGatewayV2HTTPRequestContext{
					DomainName: "squawk.test",
					HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{
						Method: http.MethodGet, Path: "/health", SourceIP: tt.sourceIP,
					},
				},
			}
			if _, err := adapter.ProxyWithContext(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("sourceIp=%q X-Forwarded-For=%q: got %q, want %q", tt.sourceIP, tt.xff, got, tt.want)
			}
		})
	}
}
