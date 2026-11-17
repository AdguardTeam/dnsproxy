package proxy

import (
	"testing"

	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

func TestProxy_logDNSMessage_noDebug(t *testing.T) {
	// Don't run in parallel, because [testing.AllocsPerRun] counts the
	// allocations of all goroutines.

	// testLogger discards all levels, including debug.
	p := &Proxy{
		logger: testLogger,
	}

	req := (&dns.Msg{}).SetQuestion("example.org.", dns.TypeA)
	resp := (&dns.Msg{}).SetReply(req)
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	allocs := testing.AllocsPerRun(100, func() {
		p.logDNSMessage(ctx, req)
		p.logDNSMessage(ctx, resp)
	})

	assert.Zero(t, allocs)
}
