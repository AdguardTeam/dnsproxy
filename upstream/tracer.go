package upstream

import (
	"context"
	"net"

	"github.com/miekg/dns"
)

// ExchangeTracer observes upstream DNS exchanges.  Implementations must be safe
// for concurrent use.
type ExchangeTracer interface {
	// On handles exchange event.  It must not modify event.  event must not be
	// nil.
	On(ctx context.Context, event ExchangeTracerEvent)
}

// ExchangeTracerEvent represents an upstream DNS exchange event.
type ExchangeTracerEvent interface{ isExchangeTracerEvent() }

// ExchangeTracerEventBeforeSend is the [ExchangeTracerEvent], which is
// constructed right before sending request to upstream.
type ExchangeTracerEventBeforeSend struct {
	// Request is the exchanging DNS request.  It must not be nil.
	Request *dns.Msg

	// Addr is the connection remote address.
	//
	// TODO(f.setrakov): Consider requiring it not to be nil.
	Addr net.Addr

	// Proto is the transport protocol of the upstream connection, e.g. "udp".
	Proto string
}

// type check
var _ ExchangeTracerEvent = ExchangeTracerEventBeforeSend{}

// isExchangeTracerEvent implements the [ExchangeTracerEvent] interface for
// ExchangeTracerEventBeforeSend.
func (ExchangeTracerEventBeforeSend) isExchangeTracerEvent() {}
