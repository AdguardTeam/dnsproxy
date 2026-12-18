package proxy

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/cache/bytecache"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/miekg/dns"
)

// uint* sizes in bytes to improve readability.
//
// TODO(e.burkov): Remove when there will be a more regardful way to define
// those.  See https://github.com/golang/go/issues/29982.
const (
	uint16sz = 2
	uint64sz = 8
)

// TODO(e.burkov):  Consider making configurable.
const (
	// recursionTTL is the time recursive request is cached for.
	recursionTTL = 1 * time.Second

	// cachedRecurrentReqNum is the maximum number of cached recurrent requests.
	cachedRecurrentReqNum = 1000
)

// recursionDetector detects recursion in DNS forwarding.
type recursionDetector struct {
	recentRequests bytecache.Interface
	ttl            time.Duration
}

// check checks if the passed req was already sent by the server.  msg must not
// be nil.
func (rd *recursionDetector) check(msg *dns.Msg) (ok bool) {
	if len(msg.Question) == 0 {
		return false
	}

	key := msgToSignature(msg)
	expireData, ok := rd.recentRequests.Get(key)
	if !ok {
		return false
	}

	expire := time.Unix(0, int64(binary.BigEndian.Uint64(expireData)))

	return time.Now().Before(expire)
}

// add caches the msg if it has anything in the questions section.  msg must not
// be nil.
func (rd *recursionDetector) add(msg *dns.Msg) {
	now := time.Now()

	if len(msg.Question) == 0 {
		return
	}

	key := msgToSignature(msg)
	expire64 := uint64(now.Add(rd.ttl).UnixNano())
	expire := make([]byte, uint64sz)
	binary.BigEndian.PutUint64(expire, expire64)

	rd.recentRequests.Set(key, expire)
}

// clear clears the recent requests cache.
func (rd *recursionDetector) clear() {
	rd.recentRequests.Clear()
}

// newRecursionDetector returns the initialized *recursionDetector.
func newRecursionDetector(ttl time.Duration, suspectsNum uint64) (rd *recursionDetector) {
	return &recursionDetector{
		recentRequests: bytecache.NewDefault(&bytecache.DefaultConfig{
			MaxCount: suspectsNum,
		}),
		ttl: ttl,
	}
}

// msgToSignature converts msg into it's signature represented in bytes.  msg
// must not be nil.
func msgToSignature(msg *dns.Msg) (sig []byte) {
	sig = make([]byte, uint16sz*2+netutil.MaxDomainNameLen)
	// The binary.BigEndian byte order is used everywhere except when the real
	// machine's endianness is needed.
	byteOrder := binary.BigEndian
	byteOrder.PutUint16(sig[0:], msg.Id)
	q := msg.Question[0]
	byteOrder.PutUint16(sig[uint16sz:], q.Qtype)
	copy(sig[2*uint16sz:], []byte(q.Name))

	return sig
}

// recursionDetectorExchangeTracer is the [upstream.ExchangeTracer]
// implementation that tracks event request in recursion detector.
type recursionDetectorExchangeTracer struct {
	// detector is used to track forwarded UDP requests.  It must not be nil.
	detector *recursionDetector
}

// type check
var _ upstream.ExchangeTracer = (*recursionDetectorExchangeTracer)(nil)

// On implements the [upstream.ExchangeTracer] interface for
// *recursionDetectorExchangeTracer.
func (r *recursionDetectorExchangeTracer) On(
	ctx context.Context,
	event upstream.ExchangeTracerEvent,
) {
	eventBeforeSend, ok := event.(*upstream.ExchangeTracerEventBeforeSend)
	if !ok {
		return
	}

	r.detector.add(eventBeforeSend.Request)
}
