package upstream

import (
	"context"
	"net"

	"github.com/miekg/dns"
)

// ExchangeTracer observes upstream DNS exchanges.  Implementations must be safe
// for concurrent use.
//
// NOTE: [Upstream] implementations may ignore the tracer completely or use a
// limited number of events.
type ExchangeTracer interface {
	// On handles exchange event.  It must not modify event.  event must not be
	// nil.
	On(ctx context.Context, event ExchangeTracerEvent)
}

// ExchangeTracerEvent represents an upstream DNS exchange event.  The
// implementations are:
//   - *[ExchangeTracerEventBeforeSend]
type ExchangeTracerEvent interface{ isExchangeTracerEvent() }

// ExchangeTracerEventBeforeSend is the [ExchangeTracerEvent], which is
// constructed right before sending request to upstream.  Behavior with regard
// to main, fallback, and private upstreams depends on the upstream
// implementation.
//
// NOTE: When multiple upstreams are involved, the number of calls to
// [ExchangeTracer.On] is unspecified.
type ExchangeTracerEventBeforeSend struct {
	// Request is the exchanging DNS request.  It must not be nil.  It must not
	// be modified or retained after [ExchangeTracer.On] return.
	Request *dns.Msg

	// Addr is the connection remote address.
	//
	// TODO(f.setrakov): Consider requiring it not to be nil.
	Addr net.Addr

	// Proto is the server protocol of the upstream connection.  It must be one
	// of the following:
	//	- "udp"
	//	- "tcp"
	//	- "tls"
	//	- "https"
	//	- "quic"
	//	- "dnscrypt"
	Proto string
}

// type check
var _ ExchangeTracerEvent = (*ExchangeTracerEventBeforeSend)(nil)

// isExchangeTracerEvent implements the [ExchangeTracerEvent] interface for
// *ExchangeTracerEventBeforeSend.
func (*ExchangeTracerEventBeforeSend) isExchangeTracerEvent() {}
