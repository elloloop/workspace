package ratelimit

import (
	"net/netip"
	"strings"
)

// ipv6ClientPrefixBits is the IPv6 prefix one client is assumed to hold: a
// single host is routinely given a whole /64, so keying on the full address
// would hand it 2^64 budgets.
const ipv6ClientPrefixBits = 64

// AddrKey is the limiter key for a client address: the address itself for
// IPv4, its /64 for IPv6.
func AddrKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(ipv6ClientPrefixBits)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// ForwardedForHeader carries the client address chain a proxy appends to.
const ForwardedForHeader = "X-Forwarded-For"

// ClientKey identifies the request source for rate limiting. It is the peer
// address unless the peer is a trusted proxy; then it is the nearest
// X-Forwarded-For hop, read from the right, that is not itself a trusted
// proxy. Hops a client wrote sit to the left of the ones the trusted proxies
// appended, so a client cannot choose its own key by sending the header. An
// unparseable hop stops the walk at the last trusted address. Addresses are
// keyed by AddrKey.
func ClientKey(peerAddress string, forwarded []string, trusted []netip.Prefix) string {
	peer := peerAddr(peerAddress)
	if !peer.IsValid() {
		return peerAddress
	}
	key := peer
	if !isTrustedProxy(key, trusted) {
		return AddrKey(key)
	}
	hops := forwardedHops(forwarded)
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(hops[i])
		if err != nil {
			break
		}
		key = hop.Unmap()
		if !isTrustedProxy(key, trusted) {
			break
		}
	}
	return AddrKey(key)
}

// peerAddr parses the connection's remote address, with or without a port.
func peerAddr(addr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

func isTrustedProxy(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedHops flattens every X-Forwarded-For header line into one ordered,
// trimmed list of hops, leftmost first.
func forwardedHops(values []string) []string {
	var hops []string
	for _, v := range values {
		for _, h := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(h))
		}
	}
	return hops
}
