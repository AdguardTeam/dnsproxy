package upstream

import "context"

// ctxKey is the type for context keys.
type ctxKey uint8

// Context key values.
const (
	ctxKeyTracer ctxKey = iota
)

// ContextWithExchangeTracer returns a new context with the given exchange
// tracer.  tracer must not be nil.
func ContextWithExchangeTracer(
	parent context.Context,
	tracer ExchangeTracer,
) (ctx context.Context) {
	return context.WithValue(parent, ctxKeyTracer, tracer)
}

// ExchangeTracerFromContext returns an exchange tracer from context, if any.
func ExchangeTracerFromContext(ctx context.Context) (l ExchangeTracer, ok bool) {
	v := ctx.Value(ctxKeyTracer)
	if v == nil {
		return nil, false
	}

	return v.(ExchangeTracer), true
}
