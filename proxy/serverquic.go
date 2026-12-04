package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/AdguardTeam/dnsproxy/internal/bootstrap"
	"github.com/AdguardTeam/dnsproxy/proxyutil"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/syncutil"
	"github.com/bluele/gcache"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// NextProtoDQ is the ALPN token for DoQ. During connection establishment,
// DNS/QUIC support is indicated by selecting the ALPN token "dq" in the
// crypto handshake.
// DoQ RFC: https://www.rfc-editor.org/rfc/rfc9250.html
const NextProtoDQ = "doq"

// compatProtoDQ is a list of ALPN tokens used by a QUIC connection.
// NextProtoDQ is the latest draft version supported by dnsproxy, but it also
// includes previous drafts.
var compatProtoDQ = []string{NextProtoDQ, "doq-i02", "doq-i00", "dq"}

// maxQUICIdleTimeout is maximum QUIC idle timeout.  It corresponds with the
// default value in quic-go.
const maxQUICIdleTimeout = 30 * time.Second

// quicAddrValidatorCacheSize is the size of the cache that we use in the QUIC
// address validator.
//
// TODO(a.garipov): Consider making it configurable.
const quicAddrValidatorCacheSize = 1000

// quicAddrValidatorCacheTTL is time-to-live for cache items in the QUIC address
// validator.
//
// TODO(a.garipov): Consider making it configurable.
const quicAddrValidatorCacheTTL = 30 * time.Minute

const (
	// DoQCodeNoError is used when the connection or stream needs to be closed,
	// but there is no error to signal.
	DoQCodeNoError quic.ApplicationErrorCode = 0

	// DoQCodeInternalError signals that the DoQ implementation encountered
	// an internal error and is incapable of pursuing the transaction or the
	// connection.
	DoQCodeInternalError quic.ApplicationErrorCode = 1

	// DoQCodeProtocolError signals that the DoQ implementation encountered
	// a protocol error and is forcibly aborting the connection.
	DoQCodeProtocolError quic.ApplicationErrorCode = 2
)

// initQUICListeners creates QUIC listeners for the DoQ server.
func (p *Proxy) initQUICListeners(ctx context.Context) (err error) {
	for _, a := range p.quicListenAddr {
		var (
			conn *net.UDPConn
			ln   *quic.EarlyListener
			tr   *quic.Transport
		)

		conn, ln, tr, err = p.listenQUIC(ctx, a)
		if err != nil {
			return fmt.Errorf("listening on quic addr %s: %w", a, err)
		}

		p.quicConns = append(p.quicConns, conn)
		p.quicTransports = append(p.quicTransports, tr)
		p.quicListen = append(p.quicListen, ln)
	}

	return nil
}

// listenQUIC returns a new UDP connection listening on addr, the QUIC listener
// utilizing it, and the associated QUIC transport.
func (p *Proxy) listenQUIC(
	ctx context.Context,
	addr *net.UDPAddr,
) (conn *net.UDPConn, l *quic.EarlyListener, tr *quic.Transport, err error) {
	p.logger.InfoContext(ctx, "creating quic listener", "addr", addr)

	err = p.bindWithRetry(ctx, func() (listenErr error) {
		conn, listenErr = net.ListenUDP(bootstrap.NetworkUDP, addr)

		// Don't wrap the error since it's informative enough as is.
		return listenErr
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listening to udp socket: %w", err)
	}

	v := newQUICAddrValidator(quicAddrValidatorCacheSize, quicAddrValidatorCacheTTL)
	tr = &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: v.requiresValidation,
	}

	tlsConfig := p.tlsConf.Clone()
	tlsConfig.NextProtos = compatProtoDQ
	l, err = tr.ListenEarly(
		tlsConfig,
		newServerQUICConfig(),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listening early: %w", err)
	}

	p.logger.InfoContext(ctx, "listening quic", "addr", l.Addr())

	return conn, l, tr, nil
}

// quicPacketLoop listens for incoming QUIC packets.  This method is supposed to
// be run in a separate goroutine.  l and reqSema must not be nil.
//
// See also the comment on [Proxy.requestsSema].
func (p *Proxy) quicPacketLoop(
	ctx context.Context,
	l *quic.EarlyListener,
	reqSema syncutil.Semaphore,
) {
	p.logger.InfoContext(ctx, "entering dns-over-quic listener loop", "addr", l.Addr())

	for {
		conn, err := p.acceptQUICConn(ctx, l)
		if err != nil {
			if isNonCriticalNetError(err) {
				// Non-critical errors, do not register in the metrics or log
				// anywhere.
				continue
			}

			logQUICError(ctx, "accepting quic conn", err, p.logger)

			break
		}

		err = reqSema.Acquire(ctx)
		if err != nil {
			p.logger.ErrorContext(
				ctx,
				"acquiring semaphore",
				"proto", ProtoQUIC,
				slogutil.KeyError, err,
			)

			break
		}
		go func() {
			defer slogutil.RecoverAndLog(ctx, p.logger)
			defer reqSema.Release()

			p.handleQUICConnection(ctx, conn, reqSema)
		}()
	}
}

// acceptQUICConn reads and accepts a single QUIC connection.  l must not be
// nil.
func (p *Proxy) acceptQUICConn(
	ctx context.Context,
	l *quic.EarlyListener,
) (conn *quic.Conn, err error) {
	acceptCtx, cancel := context.WithDeadline(ctx, p.time.Now().Add(defaultTimeout))
	defer cancel()

	return l.Accept(acceptCtx)
}

// isNonCriticalNetError is a helper that returns true if err is a
// [context.DeadlineExceeded], or [net.Error] with [net.Error.Timeout] returning
// true.  This is used to filter out non-critical errors in accept loops.
func isNonCriticalNetError(err error) (ok bool) {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var netErr net.Error
	if netErr, ok = errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}

	return false
}

// logQUICError writes suitable log message for the given err.  l must not be
// nil.
func logQUICError(ctx context.Context, prefix string, err error, l *slog.Logger) {
	if isQUICErrorForDebugLog(err) {
		l.DebugContext(
			ctx,
			"closed or timed out",
			slogutil.KeyPrefix, prefix,
			slogutil.KeyError, err,
		)
	} else {
		l.ErrorContext(ctx, prefix, slogutil.KeyError, err)
	}
}

// handleQUICConnection handles a new QUIC connection.  It waits for new streams
// and passes them to handleQUICStream.  conn and reqSema must not be nil.
//
// See also the comment on [Proxy.requestsSema].
func (p *Proxy) handleQUICConnection(
	ctx context.Context,
	conn *quic.Conn,
	reqSema syncutil.Semaphore,
) {
	for {
		// The stub to resolver DNS traffic follows a simple pattern in which
		// the client sends a query, and the server provides a response.  This
		// design specifies that for each subsequent query on a QUIC connection
		// the client MUST select the next available client-initiated
		// bidirectional stream.
		stream, err := p.acceptStream(ctx, conn)
		if err != nil {
			logQUICStreamError(ctx, "accepting quic stream", err, p.logger)

			// Close the connection to make sure resources are freed.
			closeQUICConn(conn, DoQCodeNoError, p.logger)

			return
		}

		err = reqSema.Acquire(ctx)
		if err != nil {
			p.logger.ErrorContext(ctx, "acquiring semaphore", slogutil.KeyError, err)

			// Close the connection to make sure resources are freed.
			closeQUICConn(conn, DoQCodeNoError, p.logger)

			return
		}
		// TODO(e.burkov):  Get rid of anonymous goroutine and use a named
		// function instead.
		go func() {
			defer reqSema.Release()

			p.handleQUICStream(ctx, stream, conn)

			// The server MUST send the response(s) on the same stream and MUST
			// indicate, after the last response, through the STREAM FIN
			// mechanism that no further data will be sent on that stream.
			_ = stream.Close()
		}()
	}
}

// logQUICStreamError writes suitable log message for the given err.  Skips
// [context.DeadlineExceeded] and timeout errors.  l must not be nil.
func logQUICStreamError(ctx context.Context, prefix string, err error, l *slog.Logger) {
	if isNonCriticalNetError(err) {
		return
	}

	logQUICError(ctx, prefix, err, l)
}

// acceptStream accepts and starts processing a single QUIC stream.  All
// arguments must not be nil.
//
// NOTE:  Any error returned from this method stops handling on conn.
func (p *Proxy) acceptStream(
	parent context.Context,
	conn *quic.Conn,
) (stream *quic.Stream, err error) {
	// The stub to resolver DNS traffic follows a simple pattern in which the
	// client sends a query, and the server provides a response.  This design
	// specifies that for each subsequent query on a QUIC connection the client
	// MUST select the next available client-initiated bidirectional stream.
	ctx, cancel := context.WithDeadline(parent, p.time.Now().Add(maxQUICIdleTimeout))
	defer cancel()

	// For some reason AcceptStream below seems to get stuck even when ctx is
	// canceled.  As a mitigation, check the context manually right before
	// feeding it into AcceptStream.
	//
	// TODO(a.garipov): Try to reproduce and report.
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("checking accept ctx: %w", ctx.Err())
	default:
		// Go on.
	}

	stream, err = conn.AcceptStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("accepting quic stream: %w", err)
	}

	err = stream.SetReadDeadline(p.time.Now().Add(defaultTimeout))
	if err != nil {
		return nil, fmt.Errorf("setting read deadline: %w", err)
	}

	err = stream.SetWriteDeadline(p.time.Now().Add(defaultTimeout))
	if err != nil {
		return nil, fmt.Errorf("setting write deadline: %w", err)
	}

	return stream, nil
}

// handleQUICStream reads DNS queries from the stream, processes them, and
// writes back the response.  stream and conn must not be nil.  It is intended
// to be used as a goroutine.
func (p *Proxy) handleQUICStream(ctx context.Context, stream *quic.Stream, conn *quic.Conn) {
	defer slogutil.RecoverAndLog(ctx, p.logger)

	bufPtr := p.bytesPool.Get()
	defer p.bytesPool.Put(bufPtr)

	ctx, cancel := p.reqCtx.New(ctx)
	defer cancel()

	// One query - one stream.
	// The client MUST select the next available client-initiated bidirectional
	// stream for each subsequent query on a QUIC connection.

	// err is not checked here because STREAM FIN sent by the client is
	// indicated as error here.  Instead, we should check the number of bytes
	// received.
	buf := *bufPtr
	n, err := readAll(stream, buf)

	// Note that io.EOF does not really mean that there's any error, this is
	// just a signal that there will be no data to read anymore from this
	// stream.
	if (err != nil && err != io.EOF) || n < minDNSPacketSize {
		logShortQUICRead(ctx, err, p.logger)

		return
	}

	// In theory, we should use ALPN to get the DoQ version properly. However,
	// since there are not too many versions now, we only check how the DNS
	// query is encoded. If it's sent with a 2-byte prefix, we consider this a
	// DoQ v1. Otherwise, a draft version.
	doqVersion := DoQv1
	req := &dns.Msg{}

	// Note that we support both the old drafts and the new RFC. In the old
	// draft DNS messages were not prefixed with the message length.
	packetLen := binary.BigEndian.Uint16(buf[:2])
	if packetLen == uint16(n-2) {
		err = req.Unpack(buf[2:n])
	} else {
		err = req.Unpack(buf[:n])
		doqVersion = DoQv1Draft
	}

	if err != nil {
		p.logger.ErrorContext(ctx, "unpacking quic packet", slogutil.KeyError, err)
		closeQUICConn(conn, DoQCodeProtocolError, p.logger)

		return
	}

	if !validQUICMsg(ctx, conn, req, p.logger) {
		// If a peer encounters such an error condition, it is considered a
		// fatal error. It SHOULD forcibly abort the connection using QUIC's
		// CONNECTION_CLOSE mechanism and SHOULD use the DoQ error code
		// DOQ_PROTOCOL_ERROR.
		closeQUICConn(conn, DoQCodeProtocolError, p.logger)

		return
	}

	d := p.newDNSContext(ProtoQUIC, req, netutil.NetAddrToAddrPort(conn.RemoteAddr()))
	d.QUICStream = stream
	d.QUICConnection = conn
	d.DoQVersion = doqVersion

	err = p.handleDNSRequest(ctx, d)
	if err != nil {
		p.logger.DebugContext(
			ctx,
			"error handling dns request",
			"proto", d.Proto,
			slogutil.KeyError, err,
		)
	}
}

// respondQUIC writes a response to the QUIC stream.  d must not be nil.
func (p *Proxy) respondQUIC(d *DNSContext) error {
	resp := d.Res

	if resp == nil {
		// If no response has been written, close the QUIC connection now.
		closeQUICConn(d.QUICConnection, DoQCodeInternalError, p.logger)

		return errors.Error("no response to write")
	}

	bytes, err := resp.Pack()
	if err != nil {
		return fmt.Errorf("converting message to wire format: %w", err)
	}

	// Depending on the DoQ version with either write a 2-bytes prefixed message
	// or just write the message (for old draft versions).
	var buf []byte
	switch d.DoQVersion {
	case DoQv1:
		buf = proxyutil.AddPrefix(bytes)
	case DoQv1Draft:
		buf = bytes
	default:
		return fmt.Errorf("invalid protocol version: %d", d.DoQVersion)
	}

	n, err := d.QUICStream.Write(buf)
	if err != nil {
		return fmt.Errorf("writing data to stream: %w", err)
	}

	if n != len(buf) {
		return fmt.Errorf("wrote %d bytes to stream, want %d", n, len(buf))
	}

	return nil
}

// validQUICMsg validates the incoming DNS message and returns false if
// something is wrong with the message.  conn, req, and l must not be nil.
func validQUICMsg(ctx context.Context, conn *quic.Conn, req *dns.Msg, l *slog.Logger) (ok bool) {
	// See https://www.rfc-editor.org/rfc/rfc9250.html#name-protocol-errors

	// 1. Client or server receives a message with a non-zero Message ID.
	//
	// We do consciously not validate this case since there are stub proxies
	// that are sending a non-zero Message IDs.
	//
	// 2. Client or server receives a STREAM FIN before receiving all the bytes
	// for a message indicated in the 2-octet length field.
	//
	// 3. Server receives more than one query on a stream.
	//
	// These cases are covered earlier when unpacking the DNS message.
	//
	// 4. Client or server does not indicate the expected STREAM FIN after
	// sending requests or responses (see Section 4.2).
	//
	// This is quite problematic to validate this case since this would imply we
	// have to wait until STREAM FIN is arrived before we start processing the
	// message.  So we're consciously ignoring this case in this implementation.
	//
	// 5. Implementation receives a message containing the edns-tcp-keepalive
	// EDNS(0) Option [RFC7828] (see Section 5.5.2).
	if opt := req.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			// Check for EDNS TCP keepalive option
			if option.Option() == dns.EDNS0TCPKEEPALIVE {
				l.DebugContext(ctx, "client sent edns0 tcp keepalive option")

				return false
			}
		}
	}

	// 6. Client or a server attempts to open a unidirectional QUIC stream.
	//
	// This case can only be handled when writing a response.
	//
	// 7. Server receives a "replayable" transaction in 0-RTT data.
	//
	// Per RFC 9250 Section 4.5, only QUERY and NOTIFY transactions may be
	// processed from 0-RTT early data.  Any other transaction received as early
	// data is treated as a protocol error and aborts the connection.
	if isNonReplayableEarlyData(conn, req) {
		l.DebugContext(
			ctx,
			"client sent non-replayable transaction as 0-rtt data",
			"opcode", req.Opcode,
		)

		return false
	}

	return true
}

// isNonReplayableEarlyData returns true if req was received as QUIC 0-RTT early
// data and its opcode is not safe to process before the handshake completes.
// Per RFC 9250 Section 4.5, only QUERY and NOTIFY transactions may be processed
// from 0-RTT data.  conn and req must not be nil.
//
// See https://www.rfc-editor.org/rfc/rfc9250#section-4.5.
func isNonReplayableEarlyData(conn *quic.Conn, req *dns.Msg) (ok bool) {
	if isReplayableOpcode(req.Opcode) {
		return false
	}

	if !conn.ConnectionState().Used0RTT {
		return false
	}

	// The data is early data only if it arrived before the handshake completed
	// on a resumed 0-RTT connection.
	select {
	case <-conn.HandshakeComplete():
		return false
	default:
		return true
	}
}

// isReplayableOpcode returns true if a transaction with the given DNS opcode is
// safe to process from QUIC 0-RTT early data.  Per RFC 9250 Section 4.5, only
// QUERY and NOTIFY transactions are considered replayable.
//
// See https://www.rfc-editor.org/rfc/rfc9250#section-4.5.
func isReplayableOpcode(opcode int) (ok bool) {
	return opcode == dns.OpcodeQuery || opcode == dns.OpcodeNotify
}

// logShortQUICRead is a logging helper for short reads from a QUIC stream.  l
// must not be nil.
func logShortQUICRead(ctx context.Context, err error, l *slog.Logger) {
	if err == nil {
		l.InfoContext(ctx, "quic packet too short for dns query")

		return
	}

	logQUICError(ctx, "reading from quic stream", err, l)
}

const (
	// qCodeNoError is returned when the QUIC connection was gracefully closed
	// and there is no error to signal.
	qCodeNoError = quic.ApplicationErrorCode(quic.NoError)

	// qCodeApplicationErrorError is used for Initial and Handshake packets.
	// This error is considered as non-critical and will not be logged as error.
	qCodeApplicationErrorError = quic.ApplicationErrorCode(quic.ApplicationErrorErrorCode)
)

// isQUICErrorForDebugLog returns true if err is a non-critical error, most
// probably related to the current QUIC implementation.  err must not be nil.
//
// TODO(ameshkov): re-test when updating quic-go.
func isQUICErrorForDebugLog(err error) (ok bool) {
	if errors.Is(err, quic.ErrServerClosed) {
		// This error is returned when the QUIC listener was closed by us.  This
		// is an expected error, we don't need the detailed logs here.
		return true
	}

	var qAppErr *quic.ApplicationError
	if qAppErr, ok = errors.AsType[*quic.ApplicationError](err); ok &&
		(qAppErr.ErrorCode == qCodeNoError || qAppErr.ErrorCode == qCodeApplicationErrorError) {
		// No need to have detailed logs for these error codes either.
		//
		// TODO(a.garipov): Consider adding other error codes.
		return true
	}

	if errors.Is(err, quic.Err0RTTRejected) {
		// This error is returned on AcceptStream calls when the server rejects
		// 0-RTT for some reason.  This is a common scenario, no need for extra
		// logs.
		return true
	}

	if errors.Is(err, context.DeadlineExceeded) {
		// Timeouts are expected in accept/read loops and shouldn't be noisy.
		return true
	}

	// This error is returned when we're trying to accept a new stream from a
	// connection that had no activity for over than the keep-alive timeout.
	// This is a common scenario, no need for extra logs.
	var qIdleErr *quic.IdleTimeoutError

	return errors.As(err, &qIdleErr)
}

// closeQUICConn quietly closes the QUIC connection.  conn and l must not be
// nil.
func closeQUICConn(conn *quic.Conn, code quic.ApplicationErrorCode, l *slog.Logger) {
	l.Debug("closing quic conn", "addr", conn.LocalAddr(), "code", code)

	err := conn.CloseWithError(code, "")
	if err != nil {
		l.Debug("closing quic connection", "code", code, slogutil.KeyError, err)
	}
}

// newServerQUICConfig creates *quic.Config populated with the default settings.
// This function is supposed to be used for the DoQ server only.
func newServerQUICConfig() (conf *quic.Config) {
	return &quic.Config{
		MaxIdleTimeout: maxQUICIdleTimeout,
		// NOTE: Disable unidirectional streams because DNSProxy does not
		// process them.  Accepting and leaving a large number of open
		// unidirectional streams can lead to memory exhaustion.
		//
		// See AGDNS-4233.
		MaxIncomingUniStreams: -1,
		// Enable 0-RTT by default for all connections on the server-side.
		Allow0RTT: true,
	}
}

// quicAddrValidator is a helper struct that holds a small LRU cache of
// addresses for which we do not require address validation.
type quicAddrValidator struct {
	cache gcache.Cache
	ttl   time.Duration
}

// newQUICAddrValidator initializes a new instance of *quicAddrValidator.
func newQUICAddrValidator(cacheSize int, ttl time.Duration) (v *quicAddrValidator) {
	return &quicAddrValidator{
		cache: gcache.New(cacheSize).LRU().Build(),
		ttl:   ttl,
	}
}

// requiresValidation determines if a QUIC Retry packet should be sent by the
// client. This allows the server to verify the client's address but increases
// the latency.
func (v *quicAddrValidator) requiresValidation(addr net.Addr) (ok bool) {
	key := netutil.NetAddrToAddrPort(addr).Addr().String()
	if v.cache.Has(key) {
		return false
	}

	err := v.cache.SetWithExpire(key, true, v.ttl)
	if err != nil {
		// Shouldn't happen, since we don't set a serialization function.
		panic(fmt.Errorf("quic validator: setting cache item: %w", err))
	}

	// Address not found in the cache so return true to make sure the server
	// will require address validation.
	return true
}

// readAll reads from r until an error or [io.EOF] into the specified buffer
// buf. A successful call returns nil err, not [io.EOF].  If the buffer is too
// small, it returns [io.ErrShortBuffer].  This function has some similarities
// to [io.ReadAll], but it reads to the specified buffer and not allocates (and
// grows) a new one.  Also, it is completely different from [io.ReadFull] as
// that one reads the exact number of bytes and readAll reads until [io.EOF] or
// until the buffer is filled.
func readAll(r io.Reader, buf []byte) (n int, err error) {
	for {
		if n == len(buf) {
			return n, io.ErrShortBuffer
		}

		var read int
		read, err = r.Read(buf[n:])
		n += read

		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return n, err
		}
	}
}
