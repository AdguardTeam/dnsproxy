package upstream

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxyutil"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSOverQUIC(t *testing.T) {
	tlsConf, rootCAs := createServerTLSConfig(t, netutil.IPv4Localhost().String())

	srv := startDoQServer(t, tlsConf, 0)

	address := fmt.Sprintf("quic://%s", srv.addr)
	var lastState tls.ConnectionState
	opts := &Options{
		Logger: testLogger,
		VerifyConnection: func(state tls.ConnectionState) error {
			lastState = state

			return nil
		},
		RootCAs: rootCAs,
	}
	u, err := AddressToUpstream(address, opts)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	uq := testutil.RequireTypeAssert[*dnsOverQUIC](t, u)
	var conn *quic.Conn

	// Test that it responds properly
	for range 10 {
		checkUpstream(t, u, address, testTimeout)

		if conn == nil {
			conn = uq.conn
		} else {
			// This way we test that the connection is properly reused.
			require.Equal(t, conn, uq.conn)
		}
	}

	// Close the connection (make sure that we re-establish the connection).
	_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "")

	// Try to establish it again.
	checkUpstream(t, u, address, testTimeout)

	// Make sure that the session has been resumed.
	require.True(t, lastState.DidResume)

	// Re-create the upstream to make the test check initialization and
	// check it for race conditions.
	u, err = AddressToUpstream(address, opts)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	checkRaceCondition(t, u)
}

func TestDNSOverQUIC_Exchange_quicCloseConn(t *testing.T) {
	// Use the same tlsConf for all servers to preserve the data necessary for
	// 0-RTT connections.
	tlsConf, rootCAs := createServerTLSConfig(t, netutil.IPv4Localhost().String())

	// Run the first server instance.
	srv := startDoQServer(t, tlsConf, 0)

	// Create a DNS-over-QUIC upstream.
	address := fmt.Sprintf("quic://%s", srv.addr)
	u, err := AddressToUpstream(address, &Options{
		Logger:  testLogger,
		RootCAs: rootCAs,
	})

	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	// Test that the upstream works properly.
	checkUpstream(t, u, address, testTimeout)

	// Close all active connections.
	err = srv.closeConns()
	require.NoError(t, err)

	// Now run several queries in parallel to check that the error from the
	// following issue is not happening:
	// https://github.com/AdguardTeam/dnsproxy/issues/389.
	//
	// Run 10 queries in parallel as the initial testing showed that this is
	// enough to trigger the race issue.
	const parallelQueries = 10

	wg := sync.WaitGroup{}
	wg.Add(parallelQueries)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	for range 10 {
		pt := testutil.PanicT{}
		go func(ctx context.Context, t assert.TestingT) {
			defer wg.Done()

			req := createTestMessage()
			_, errExch := u.Exchange(ctx, req)

			assert.NoError(t, errExch)
		}(ctx, pt)
	}

	wg.Wait()
}

func TestDNSOverQUIC_serverRestart(t *testing.T) {
	t.Parallel()

	// Use the same tlsConf for all servers to preserve the data necessary for
	// 0-RTT connections.
	tlsConf, rootCAs := createServerTLSConfig(t, netutil.IPv4Localhost().String())

	var addr netip.AddrPort
	var upsStr string
	var u Upstream

	t.Run("first_try", func(t *testing.T) {
		srv := startDoQServer(t, tlsConf, 0)

		addr = netip.MustParseAddrPort(srv.addr)
		upsStr = (&url.URL{
			Scheme: "quic",
			Host:   addr.String(),
		}).String()

		var err error
		u, err = AddressToUpstream(
			upsStr,
			&Options{
				Logger:  testLogger,
				RootCAs: rootCAs,
				Timeout: 100 * time.Millisecond,
			},
		)
		require.NoError(t, err)

		checkUpstream(t, u, upsStr, testTimeout)
	})
	require.False(t, t.Failed())
	testutil.CleanupAndRequireSuccess(t, u.Close)

	t.Run("second_try", func(t *testing.T) {
		_ = startDoQServer(t, tlsConf, int(addr.Port()))

		checkUpstream(t, u, upsStr, testTimeout)
	})
	require.False(t, t.Failed())

	t.Run("retry", func(t *testing.T) {
		ctx := testutil.ContextWithTimeout(t, testTimeout)
		_, err := u.Exchange(ctx, createTestMessage())
		require.Error(t, err)

		_ = startDoQServer(t, tlsConf, int(addr.Port()))

		checkUpstream(t, u, upsStr, testTimeout)
	})
}

func TestDNSOverQUIC_0RTT(t *testing.T) {
	tlsConf, rootCAs := createServerTLSConfig(t, netutil.IPv4Localhost().String())

	srv := startDoQServer(t, tlsConf, 0)

	tracer := &testTracer{}
	address := fmt.Sprintf("quic://%s", srv.addr)
	u, err := AddressToUpstream(address, &Options{
		Logger:     testLogger,
		QUICTracer: tracer,
		RootCAs:    rootCAs,
	})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, u.Close)

	uq := testutil.RequireTypeAssert[*dnsOverQUIC](t, u)
	req := createTestMessage()
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	// Trigger connection to a QUIC server.
	resp, err := uq.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)

	// Close the active connection to make sure we'll reconnect.
	func() {
		uq.connMu.Lock()
		defer uq.connMu.Unlock()

		err = uq.conn.CloseWithError(QUICCodeNoError, "")
		require.NoError(t, err)

		uq.conn = nil
	}()

	ctx = testutil.ContextWithTimeout(t, testTimeout)
	// Trigger second connection.
	resp, err = uq.Exchange(ctx, req)
	require.NoError(t, err)
	requireResponse(t, req, resp)

	// Check traced connections info.
	conns := tracer.connectionsInfo()
	require.Len(t, conns, 2)

	// Examine the first connection (no 0-RTT there).
	require.False(t, conns[0].is0RTT())

	// Examine the second connection (the one that used 0-RTT).
	require.True(t, conns[1].is0RTT())
}

func TestDNSOverQUIC_ReadMsg_partialRead(t *testing.T) {
	oldReq := createHostTestMessage("old.example")
	oldResp := (&dns.Msg{}).SetReply(oldReq)
	oldResp.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn("old.example"),
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		A: net.IP{192, 0, 2, 1},
	}}

	oldPacked, err := oldResp.Pack()
	require.NoError(t, err)

	oldBuf := make([]byte, 2+len(oldPacked))
	binary.BigEndian.PutUint16(oldBuf, uint16(len(oldPacked)))
	copy(oldBuf[2:], oldPacked)

	pool := &sync.Pool{
		New: func() (buf any) {
			b := make([]byte, dns.MaxMsgSize)
			copy(b, oldBuf)

			return &b
		},
	}

	ups, err := newDoQ(&url.URL{Host: "example:853"}, &Options{})
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, ups.Close)

	doq := testutil.RequireTypeAssert[*dnsOverQUIC](t, ups)
	doq.bytesPool = pool

	newAnsIP := net.IP{192, 0, 2, 2}

	newReq := createHostTestMessage("new.example")
	newResp := (&dns.Msg{}).SetReply(newReq)
	newResp.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn("new.example"),
			Rrtype: dns.TypeA,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		A: newAnsIP,
	}}

	newPacked, err := newResp.Pack()
	require.NoError(t, err)

	newBuf := make([]byte, 2+len(newPacked))
	binary.BigEndian.PutUint16(newBuf, uint16(len(newPacked)))
	copy(newBuf[2:], newPacked)

	stream := &testQUICStream{
		onRead: func(p []byte) (n int, err error) {
			if len(newBuf) == 0 {
				return 0, io.EOF
			}

			n = min(1, len(newBuf), len(p))

			copy(p, newBuf[:n])
			newBuf = newBuf[n:]

			return n, nil
		},
		onCancelRead: func(code quic.StreamErrorCode) {
			assert.Equal(t, quic.StreamErrorCode(0), code)
		},
	}

	got, err := doq.readMsg(stream)
	require.NoError(t, err)
	require.Len(t, got.Answer, 1)

	assert.Equal(t, dns.Fqdn("new.example"), got.Question[0].Name)

	a := testutil.RequireTypeAssert[*dns.A](t, got.Answer[0])

	assert.Equal(t, newAnsIP, a.A)
}

// testQUICStream is a mock implementation of the [quicStream] interface for
// tests.
type testQUICStream struct {
	onRead       func(p []byte) (n int, err error)
	onCancelRead func(code quic.StreamErrorCode)
}

// type check
var _ quicStream = (*testQUICStream)(nil)

// Read implements the [quicStream] interface for *testQUICStream.
func (s *testQUICStream) Read(p []byte) (n int, err error) {
	return s.onRead(p)
}

// CancelRead implements the [quicStream] interface for *testQUICStream.
func (s *testQUICStream) CancelRead(code quic.StreamErrorCode) {
	s.onCancelRead(code)
}

// testDoHServer is an instance of a test DNS-over-QUIC server.
type testDoQServer struct {
	// listener is the QUIC connections listener.
	listener *quic.EarlyListener

	// logger is used for serving errors logging.
	logger *slog.Logger

	// conns is the list of connections that are currently active.
	conns map[*quic.Conn]struct{}

	// connsMu protects conns.
	connsMu *sync.Mutex

	// addr is the address that this server listens to.
	addr string
}

// Shutdown stops the test server.
func (s *testDoQServer) Shutdown() (err error) {
	errConns := s.closeConns()
	errListener := s.listener.Close()

	return errors.Join(errConns, errListener)
}

// Serve serves DoQ requests.
func (s *testDoQServer) Serve() {
	for {
		var conn *quic.Conn
		var err error
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err = s.listener.Accept(ctx)
		}()
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) {
				s.logger.Debug("accept failed", slogutil.KeyError, err)
			} else {
				s.logger.Error("accept failed", slogutil.KeyError, err)
			}

			return
		}

		go s.handleQUICConnection(conn)
	}
}

// handleQUICConnection handles incoming QUIC connection.
func (s *testDoQServer) handleQUICConnection(conn *quic.Conn) {
	s.addConn(conn)
	defer s.closeConn(conn)

	for {
		ctx := context.Background()

		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}

		go func() {
			qErr := s.handleQUICStream(ctx, stream)
			if qErr != nil {
				s.logger.Error("handling", "raddr", conn.RemoteAddr(), slogutil.KeyError, qErr)

				_ = conn.CloseWithError(QUICCodeNoError, "")
			}
		}()
	}
}

// handleQUICStream handles new QUIC streams, reads DNS messages and responds to
// them.
func (s *testDoQServer) handleQUICStream(ctx context.Context, stream *quic.Stream) (err error) {
	defer slogutil.CloseAndLog(ctx, s.logger, stream, slog.LevelDebug)

	buf := make([]byte, dns.MaxMsgSize+2)
	_, err = stream.Read(buf)
	if err != nil && err != io.EOF {
		return err
	}

	stream.CancelRead(0)

	req := &dns.Msg{}
	packetLen := binary.BigEndian.Uint16(buf[:2])
	err = req.Unpack(buf[2 : packetLen+2])
	if err != nil {
		return err
	}

	resp := respondToTestMessage(req)

	buf, err = resp.Pack()
	if err != nil {
		return err
	}

	buf = proxyutil.AddPrefix(buf)
	_, err = stream.Write(buf)

	return err
}

// addConn adds conn to the list of active connections.
func (s *testDoQServer) addConn(conn *quic.Conn) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()

	s.conns[conn] = struct{}{}
}

// closeConn closes the specified QUIC connection.
func (s *testDoQServer) closeConn(conn *quic.Conn) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()

	err := conn.CloseWithError(QUICCodeNoError, "")
	if err != nil {
		s.logger.Debug("failed to close conn", slogutil.KeyError, err)
	}

	delete(s.conns, conn)
}

// closeConns closes all active connections.
func (s *testDoQServer) closeConns() (err error) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()

	var errs []error

	for conn := range s.conns {
		errConn := conn.CloseWithError(QUICCodeNoError, "")
		if errConn != nil {
			errs = append(errs, errConn)
		}

		delete(s.conns, conn)
	}

	return errors.Join(errs...)
}

// startDoQServer starts a test DoQ server.  Note that it adds its own shutdown
// to cleanup of t.
func startDoQServer(t *testing.T, tlsConf *tls.Config, port int) (s *testDoQServer) {
	tlsConf.NextProtos = []string{NextProtoDQ}

	udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)

	conn, err := net.ListenUDP("udp", udpAddr)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, conn.Close)

	transport := &quic.Transport{
		Conn: conn,
		// Necessary for 0-RTT.
		VerifySourceAddress: func(a net.Addr) bool {
			return true
		},
	}

	listen, err := transport.ListenEarly(
		tlsConf,
		&quic.Config{
			Allow0RTT: true,
		},
	)
	require.NoError(t, err)
	testutil.CleanupAndRequireSuccess(t, transport.Close)

	s = &testDoQServer{
		addr:     listen.Addr().String(),
		listener: listen,
		// TODO(d.kolyshev): Add a concurrent safe [slog.Handler] wrapper for
		// [testing.TB] log function.
		logger:  testLogger,
		conns:   map[*quic.Conn]struct{}{},
		connsMu: &sync.Mutex{},
	}

	go s.Serve()
	testutil.CleanupAndRequireSuccess(t, s.Shutdown)

	return s
}

func TestIsQUICRetryError_h3NoError(t *testing.T) {
	t.Parallel()

	h3Stream := &http3.Error{
		Remote:    true,
		ErrorCode: http3.ErrCodeNoError,
	}
	stream := &quic.StreamError{
		StreamID:  4,
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeNoError),
		Remote:    true,
	}
	app := &quic.ApplicationError{
		Remote:    true,
		ErrorCode: quic.ApplicationErrorCode(http3.ErrCodeNoError),
	}
	rejected := &quic.StreamError{
		StreamID:  4,
		ErrorCode: quic.StreamErrorCode(http3.ErrCodeRequestRejected),
		Remote:    true,
	}

	assert.True(t, isQUICRetryError(fmt.Errorf("exchanging: %w", h3Stream)))
	assert.True(t, isQUICRetryError(fmt.Errorf("reading response: %w", stream)))
	assert.True(t, isQUICRetryError(app))
	assert.False(t, isQUICRetryError(fmt.Errorf("reading response: %w", rejected)))
}
