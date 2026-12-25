package fastip

import (
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	"github.com/AdguardTeam/dnsproxy/internal/dnsproxytest"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unit is the convenient alias for struct{}.
type unit = struct{}

// TODO(m.kazantsev):  Find a way to move to ping_test.go.
func TestFastestAddr_PingAll_timeout(t *testing.T) {
	t.Run("isolated", func(t *testing.T) {
		f := New(&Config{
			Logger:         slogutil.NewDiscardLogger(),
			PrivateSubnets: testPrivateSubnets,
		})

		waitCh := make(chan unit)
		f.pinger.Control = func(_, _ string, _ syscall.RawConn) error {
			<-waitCh

			return nil
		}

		ip := netutil.IPv4Localhost()

		ctx := testutil.ContextWithTimeout(t, dnsproxytest.Timeout)
		res := f.pingAll(ctx, "", []netip.Addr{ip, ip})
		require.Nil(t, res)

		waitCh <- unit{}
	})

	t.Run("cached", func(t *testing.T) {
		f := New(&Config{
			Logger:         slogutil.NewDiscardLogger(),
			PrivateSubnets: testPrivateSubnets,
		})

		const lat uint = 42

		ip1 := netutil.IPv4Localhost()
		ip2 := netip.MustParseAddr("127.0.0.2")
		f.cacheAddSuccessful(ip1, lat)

		waitCh := make(chan unit)
		f.pinger.Control = func(_, _ string, _ syscall.RawConn) error {
			<-waitCh

			return nil
		}

		ctx := testutil.ContextWithTimeout(t, dnsproxytest.Timeout)
		res := f.pingAll(ctx, "", []netip.Addr{ip1, ip2})
		require.NotNil(t, res)

		assert.True(t, res.success)
		assert.Equal(t, lat, res.latency)

		waitCh <- unit{}
	})
}

// assertCaching checks the cache of f for containing a connection to ip with
// the specified status.
func assertCaching(t *testing.T, f *FastestAddr, ip netip.Addr, status int) {
	t.Helper()

	const tickDur = pingTCPTimeout / 16

	assert.Eventually(t, func() bool {
		ce := f.cacheFind(ip)

		return ce != nil && ce.status == status
	}, pingTCPTimeout, tickDur)
}

func TestFastestAddr_PingAll_cache(t *testing.T) {
	ip := netutil.IPv4Localhost()

	t.Run("cached_failed", func(t *testing.T) {
		f := New(&Config{
			Logger:         slogutil.NewDiscardLogger(),
			PrivateSubnets: testPrivateSubnets,
		})
		f.cacheAddFailure(ip)

		ctx := testutil.ContextWithTimeout(t, dnsproxytest.Timeout)
		res := f.pingAll(ctx, "", []netip.Addr{ip, ip})
		require.Nil(t, res)
	})

	t.Run("cached_successful", func(t *testing.T) {
		const lat uint = 1

		f := New(&Config{
			Logger:         slogutil.NewDiscardLogger(),
			PrivateSubnets: testPrivateSubnets,
		})
		f.cacheAddSuccessful(ip, lat)

		ctx := testutil.ContextWithTimeout(t, dnsproxytest.Timeout)
		res := f.pingAll(ctx, "", []netip.Addr{ip, ip})
		require.NotNil(t, res)
		assert.True(t, res.success)
		assert.Equal(t, lat, res.latency)
	})

	t.Run("not_cached", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		testutil.CleanupAndRequireSuccess(t, listener.Close)

		ip = netutil.IPv4Localhost()
		f := New(&Config{
			Logger:         slogutil.NewDiscardLogger(),
			PrivateSubnets: testPrivateSubnets,
		})

		f.pingPorts = []uint{uint(listener.Addr().(*net.TCPAddr).Port)}
		ips := []netip.Addr{ip, ip}

		wg := &sync.WaitGroup{}
		wg.Add(len(ips) * len(f.pingPorts))

		f.pinger.Control = func(_, address string, _ syscall.RawConn) (err error) {
			hostport, err := netutil.ParseHostPort(address)
			require.NoError(t, err)

			assert.Equal(t, ip.String(), hostport.Host)
			assert.Contains(t, f.pingPorts, uint(hostport.Port))

			wg.Done()

			return nil
		}

		ctx := testutil.ContextWithTimeout(t, dnsproxytest.Timeout)
		res := f.pingAll(ctx, "", ips)
		require.NotNil(t, res)

		assert.True(t, res.success)
		assertCaching(t, f, ip, 0)

		wg.Wait()
	})
}
