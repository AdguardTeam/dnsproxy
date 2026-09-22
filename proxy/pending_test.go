package proxy_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/AdguardTeam/dnsproxy/dnsproxytest"
	proxytest "github.com/AdguardTeam/dnsproxy/internal/dnsproxytest"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/testutil/servicetest"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertEqualResponses is a helper function that checks if two DNS messages are
// equal, excluding their ID.
//
// TODO(e.burkov):  Cosider using go-cmp.
func assertEqualResponses(tb testing.TB, expected, actual *dns.Msg) {
	tb.Helper()

	if expected == nil {
		require.Nil(tb, actual)

		return
	}

	require.NotNil(tb, actual)

	expectedHdr, actualHdr := expected.MsgHdr, actual.MsgHdr
	expectedHdr.Id, actualHdr.Id = 0, 0
	assert.Equal(tb, expectedHdr, actualHdr)

	assert.Equal(tb, expected.Question, actual.Question)
	assert.Equal(tb, expected.Answer, actual.Answer)
	assert.Equal(tb, expected.Ns, actual.Ns)
	assert.Equal(tb, expected.Extra, actual.Extra)
}

func TestProxy_Resolve_pendingRequests(t *testing.T) {
	t.Parallel()

	const reqsNum = 100

	// workloadWG is used to hold the upstream response until as many requests
	// as possible reach the [proxy.Resolve] method.  This is a best-effort
	// approach, so it's not strictly guaranteed to hold all requests, but it
	// works for the test.
	workloadWG := &sync.WaitGroup{}
	workloadWG.Add(reqsNum)

	reqHandler := &dnsproxytest.Handler{
		OnHandle: func(ctx context.Context, p *proxy.Proxy, d *proxy.DNSContext) (err error) {
			workloadWG.Done()

			return p.Resolve(ctx, d)
		},
	}

	once := &sync.Once{}
	u := &dnsproxytest.Upstream{
		OnExchange: func(_ context.Context, req *dns.Msg) (resp *dns.Msg, err error) {
			once.Do(func() {
				resp = (&dns.Msg{}).SetReply(req)
			})

			// Only allow a single request to be processed.
			require.NotNil(testutil.NewPanicT(t), resp)

			workloadWG.Wait()

			return resp, nil
		},
		OnAddress: func() (addr string) { return "" },
		OnClose:   func() (err error) { return nil },
	}

	p := newTestProxy(t, &proxy.Config{
		Logger:         testLogger,
		UpstreamConfig: &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}},
		TrustedProxies: proxytest.DefaultTrustedProxies,
		PendingRequests: &proxy.PendingRequestsConfig{
			Enabled: true,
		},
		RequestHandler:         reqHandler,
		UDPListenAddr:          []*net.UDPAddr{net.UDPAddrFromAddrPort(proxytest.LocalhostAnyPort)},
		TCPListenAddr:          []*net.TCPAddr{net.TCPAddrFromAddrPort(proxytest.LocalhostAnyPort)},
		CacheSizeBytes:         proxytest.CacheSize,
		CacheEnabled:           true,
		DNSSECEnabled:          true,
		EnableEDNSClientSubnet: true,
	})
	servicetest.RequireRun(t, p, proxytest.Timeout)

	addr := p.Addr(proxy.ProtoTCP).String()
	client := &dns.Client{
		Net:     string(proxy.ProtoTCP),
		Timeout: proxytest.Timeout,
	}

	resolveWG := &sync.WaitGroup{}
	responses := make([]*dns.Msg, reqsNum)
	errs := make([]error, reqsNum)

	for i := range reqsNum {
		req := (&dns.Msg{}).SetQuestion("domain.example.", dns.TypeA)
		resolveWG.Go(func() {
			reqCtx := testutil.ContextWithTimeout(t, proxytest.Timeout)
			responses[i], _, errs[i] = client.ExchangeContext(reqCtx, req, addr)
		})
	}

	resolveWG.Wait()

	require.NoError(t, errs[0])

	for i, resp := range responses[:len(responses)-1] {
		assert.Equal(t, errs[i], errs[i+1])
		assertEqualResponses(t, resp, responses[i+1])
	}
}

func TestPendingRequestsDifferentUpstreamResponses(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		releaseFirst := make(chan struct{})
		firstIP := net.IPv4(192, 0, 2, 2)
		firstUpstream := &dnsproxytest.Upstream{
			OnAddress: func() string { return "first" },
			OnExchange: func(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
				<-releaseFirst

				resp := proxytest.NewTestResponse(req)
				resp.Answer[0].(*dns.A).A = firstIP

				return resp, nil
			},
		}
		secondUpstream := &dnsproxytest.Upstream{
			OnAddress: func() string { return "second" },
			OnExchange: func(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
				return proxytest.NewTestResponse(req), nil
			},
		}
		p := newPendingTestProxy(t, firstUpstream)
		first := newPendingTestContext(firstUpstream)
		second := newPendingTestContext(secondUpstream)

		firstErr, secondErr := make(chan error, 1), make(chan error, 1)
		go func() { firstErr <- p.Resolve(t.Context(), first) }()
		synctest.Wait()
		assert.Empty(t, firstErr, "first request must still be pending")

		go func() { secondErr <- p.Resolve(t.Context(), second) }()
		synctest.Wait()

		assert.Len(t, secondErr, 1, "second request must finish while the first is pending")
		close(releaseFirst)

		require.NoError(t, <-firstErr)
		require.NoError(t, <-secondErr)
		require.NotNil(t, first.Res)
		assert.Equal(t, firstIP.To4(), proxytest.FirstIP(t, first.Res).To4())
		proxytest.RequireResponse(t, second.Req, second.Res)
	})
}

func TestPendingRequestsNestedResolveDoesNotDeadlock(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		inner := newPendingTestContext(&dnsproxytest.Upstream{
			OnAddress: func() string { return "inner" },
			OnExchange: func(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
				return proxytest.NewTestResponse(req), nil
			},
		})
		var p *proxy.Proxy
		outerUpstream := &dnsproxytest.Upstream{
			OnAddress: func() string { return "outer" },
			OnExchange: func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
				if err := p.Resolve(ctx, inner); err != nil {
					return nil, err
				}

				return inner.Res.Copy().SetReply(req), nil
			},
		}
		p = newPendingTestProxy(t, outerUpstream)
		outer := newPendingTestContext(outerUpstream)

		require.NoError(t, p.Resolve(t.Context(), outer))
		proxytest.RequireResponse(t, outer.Req, outer.Res)
	})
}

func newPendingTestProxy(t *testing.T, u upstream.Upstream) *proxy.Proxy {
	t.Helper()

	p, err := proxy.New(&proxy.Config{
		Logger:          testLogger,
		UpstreamConfig:  &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}},
		PendingRequests: &proxy.PendingRequestsConfig{Enabled: true},
		CacheEnabled:    true,
		CacheSizeBytes:  proxytest.CacheSize,
	})
	require.NoError(t, err)

	return p
}

func newPendingTestContext(u upstream.Upstream) *proxy.DNSContext {
	return &proxy.DNSContext{
		CustomUpstreamConfig: newCustomUpstreamConfig(u, true),
		Req:                  proxytest.NewTestRequest(),
	}
}
