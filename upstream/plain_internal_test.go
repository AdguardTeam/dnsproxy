package upstream

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpstream_plainDNS(t *testing.T) {
	srv := startDNSServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		resp := respondToTestMessage(req)

		err := w.WriteMsg(resp)

		pt := testutil.PanicT{}
		require.NoError(pt, err)
	})
	testutil.CleanupAndRequireSuccess(t, srv.Close)

	addr := fmt.Sprintf("127.0.0.1:%d", srv.port)
	u, err := AddressToUpstream(addr, &Options{
		Logger: testLogger,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	for range 10 {
		checkUpstream(t, u, addr, testTimeout)
	}
}

func TestUpstream_plainDNS_badID(t *testing.T) {
	req := createTestMessage()

	srv := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		badIDResp := respondToTestMessage(m)
		badIDResp.Id++
		require.NoError(testutil.PanicT{}, w.WriteMsg(badIDResp))
	})
	testutil.CleanupAndRequireSuccess(t, srv.Close)

	addr := fmt.Sprintf("127.0.0.1:%d", srv.port)
	u, err := AddressToUpstream(addr, &Options{
		Logger: testLogger,
		// Use a shorter timeout to speed up the test.
		Timeout: 100 * time.Millisecond,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	resp, err := u.Exchange(ctx, req)

	var netErr net.Error
	require.ErrorAs(t, err, &netErr)

	assert.True(t, netErr.Timeout())
	assert.Nil(t, resp)
}

func TestPlainDNS_Exchange_uniqueID(t *testing.T) {
	t.Parallel()

	t.Run("tcp", func(t *testing.T) {
		t.Parallel()

		subtestRandomizeID(t, assert.Equal, "tcp")
	})

	t.Run("udp", func(t *testing.T) {
		t.Parallel()

		subtestRandomizeID(t, assert.NotEqual, "udp")
	})
}

// subtestRandomizeID ensures that plain DNS upstream generates unique random ID
// before forwarding the request to the upstream on a given network.  wantEqual
// must not be nil.
func subtestRandomizeID(tb testing.TB, wantEqual assert.ComparisonAssertionFunc, net network) {
	req := createTestMessage()
	wantResp := respondToTestMessage(req)

	srv := startDNSServer(tb, func(w dns.ResponseWriter, m *dns.Msg) {
		pt := testutil.NewPanicT(tb)
		wantEqual(tb, wantResp.Id, m.Id)

		resp := respondToTestMessage(m)
		require.NoError(pt, w.WriteMsg(resp))
	})
	testutil.CleanupAndRequireSuccess(tb, srv.Close)

	addr := netip.AddrPortFrom(netutil.IPv4Localhost(), uint16(srv.port))
	u := url.URL{
		Scheme: net,
		Host:   addr.String(),
	}

	ups, err := AddressToUpstream(u.String(), &Options{
		Logger:  testLogger,
		Timeout: testTimeout,
	})
	require.NoError(tb, err)
	testutil.CleanupAndRequireSuccess(tb, ups.Close)

	ctx := testutil.ContextWithTimeout(tb, testTimeout)
	gotResp, err := ups.Exchange(ctx, req)
	require.NoError(tb, err)

	assert.Equal(tb, wantResp.Id, gotResp.Id)
}

func TestUpstream_plainDNS_fallbackToTCP(t *testing.T) {
	req := createTestMessage()
	goodResp := respondToTestMessage(req)

	truncResp := goodResp.Copy()
	truncResp.Truncated = true

	badQNameResp := goodResp.Copy()
	badQNameResp.Question[0].Name = "bad." + req.Question[0].Name

	badQTypeResp := goodResp.Copy()
	badQTypeResp.Question[0].Qtype = dns.TypeCNAME

	testCases := []struct {
		udpResp *dns.Msg
		name    string
		wantUDP int
		wantTCP int
	}{{
		udpResp: goodResp,
		name:    "all_right",
		wantUDP: 1,
		wantTCP: 0,
	}, {
		udpResp: truncResp,
		name:    "truncated_response",
		wantUDP: 1,
		wantTCP: 1,
	}, {
		udpResp: badQNameResp,
		name:    "bad_qname",
		wantUDP: 1,
		wantTCP: 1,
	}, {
		udpResp: badQTypeResp,
		name:    "bad_qtype",
		wantUDP: 1,
		wantTCP: 1,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var udpReqNum, tcpReqNum atomic.Uint32
			srv := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
				var resp *dns.Msg
				if w.RemoteAddr().Network() == networkUDP {
					udpReqNum.Add(1)
					resp = tc.udpResp.Copy()
					resp.Id = m.Id
				} else {
					tcpReqNum.Add(1)
					resp = goodResp.Copy()
					resp.Id = m.Id
				}

				require.NoError(testutil.PanicT{}, w.WriteMsg(resp))
			})
			testutil.CleanupAndRequireSuccess(t, srv.Close)

			addr := fmt.Sprintf("127.0.0.1:%d", srv.port)
			u, err := AddressToUpstream(addr, &Options{
				Logger: testLogger,
				// Use a shorter timeout to speed up the test.
				Timeout: 100 * time.Millisecond,
			})
			require.NoError(t, err)
			testutil.CleanupAndRequireSuccess(t, u.Close)

			ctx := testutil.ContextWithTimeout(t, testTimeout)
			resp, err := u.Exchange(ctx, req)
			require.NoError(t, err)
			requireResponse(t, req, resp)

			assert.Equal(t, tc.wantUDP, int(udpReqNum.Load()))
			assert.Equal(t, tc.wantTCP, int(tcpReqNum.Load()))
		})
	}
}

// testDNSServer is a simple DNS server that can be used in unit-tests.
type testDNSServer struct {
	udpListener net.PacketConn
	tcpListener net.Listener
	udpSrv      *dns.Server
	tcpSrv      *dns.Server
	port        int
}

// type check
var _ io.Closer = (*testDNSServer)(nil)

// startDNSServer a test DNS server.
func startDNSServer(tb testing.TB, handler dns.HandlerFunc) (s *testDNSServer) {
	tb.Helper()

	s = &testDNSServer{}

	udpListener, err := net.ListenPacket("udp", netutil.IPv4LocalhostZeroPortString)
	require.NoError(tb, err)

	s.port = testutil.RequireTypeAssert[*net.UDPAddr](tb, udpListener.LocalAddr()).Port
	s.udpListener = udpListener

	s.tcpListener, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port))
	require.NoError(tb, err)

	s.udpSrv = &dns.Server{
		PacketConn: s.udpListener,
		Handler:    handler,
	}

	s.tcpSrv = &dns.Server{
		Listener: s.tcpListener,
		Handler:  handler,
	}

	go func() {
		pt := testutil.PanicT{}
		require.NoError(pt, s.udpSrv.ActivateAndServe())
	}()

	go func() {
		pt := testutil.PanicT{}
		require.NoError(pt, s.tcpSrv.ActivateAndServe())
	}()

	return s
}

// Close implements the io.Closer interface for *testDNSServer.
func (s *testDNSServer) Close() (err error) {
	udpErr := s.udpSrv.Shutdown()
	tcpErr := s.tcpSrv.Shutdown()

	return errors.Join(udpErr, tcpErr)
}
