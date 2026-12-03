package ratelimit

import (
	"net/netip"
	"testing"
)

// TestClientKeyIgnoresSpoofedForwardedFor is the regression for the admin
// limiter trusting X-Forwarded-For from anyone: a client could send a new
// header value per attempt and get a fresh bucket each time. The header is
// believed only from a configured trusted proxy, and even then only the hops
// those proxies appended, read from the right.
func TestClientKeyIgnoresSpoofedForwardedFor(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name      string
		peer      string
		forwarded []string
		trusted   []netip.Prefix
		want      string
	}{
		{"no trusted proxies: header ignored", "198.51.100.7:4242", []string{"203.0.113.1"}, nil, "198.51.100.7"},
		{"untrusted peer: header ignored", "198.51.100.7:4242", []string{"203.0.113.1"}, proxies, "198.51.100.7"},
		{"trusted proxy: the client it saw", "10.0.0.5:4242", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
		{"client-written hops to the left are ignored", "10.0.0.5:4242", []string{"1.2.3.4, 5.6.7.8, 203.0.113.9"}, proxies, "203.0.113.9"},
		{"a chain of trusted proxies is walked", "10.0.0.5:4242", []string{"203.0.113.9, 10.1.1.1", "10.2.2.2"}, proxies, "203.0.113.9"},
		{"garbage hop stops at the last trusted address", "10.0.0.5:4242", []string{"203.0.113.9, not-an-ip"}, proxies, "10.0.0.5"},
		{"trusted proxy with no header", "10.0.0.5:4242", nil, proxies, "10.0.0.5"},
		{"IPv4-mapped IPv6 peer is matched as IPv4", "[::ffff:10.0.0.5]:4242", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClientKey(tc.peer, tc.forwarded, tc.trusted); got != tc.want {
				t.Fatalf("ClientKey = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClientKeyGroupsIPv6ByPrefix: an IPv6 client is one budget per /64, so
// rotating through the addresses of its own /64 buys nothing; IPv4 keeps one
// budget per address.
func TestClientKeyGroupsIPv6ByPrefix(t *testing.T) {
	a := ClientKey("[2001:db8:1:2::1]:4242", nil, nil)
	b := ClientKey("[2001:db8:1:2:ffff:ffff:ffff:ffff]:4242", nil, nil)
	other := ClientKey("[2001:db8:1:3::1]:4242", nil, nil)
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("one /64 keyed as %q and %q, want 2001:db8:1:2::/64 for both", a, b)
	}
	if other == a {
		t.Fatal("a different /64 shares the budget")
	}
	if got := ClientKey("198.51.100.7:4242", nil, nil); got != "198.51.100.7" {
		t.Fatalf("IPv4 key = %q", got)
	}
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if got := ClientKey("10.0.0.5:4242", []string{"2001:db8:1:2::99"}, proxies); got != "2001:db8:1:2::/64" {
		t.Fatalf("forwarded IPv6 client key = %q", got)
	}
}
