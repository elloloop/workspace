package connect

import (
	"net/netip"

	"connectrpc.com/connect"

	"github.com/elloloop/workspace/internal/ratelimit"
)

// callerKey is the rate-limit key of a request's source (ratelimit.ClientKey).
func callerKey(req connect.AnyRequest, trusted []netip.Prefix) string {
	return ratelimit.ClientKey(req.Peer().Addr, req.Header().Values(ratelimit.ForwardedForHeader), trusted)
}
