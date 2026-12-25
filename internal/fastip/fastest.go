// Package fastip implements the algorithm that allows to query multiple
// resolvers, ping all IP addresses that were returned, and return the fastest
// one among them.
package fastip

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/cache/bytecache"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/c2h5oh/datasize"
	"github.com/miekg/dns"
)

const (
	// defaultLogPrefix is the default prefix for logging.
	defaultLogPrefix = "fastip"

	// defaultPingWaitTimeout is the default period of time for waiting ping
	// operations to finish.
	defaultPingWaitTimeout = 1 * time.Second
)

// FastestAddr provides methods to determine the fastest network addresses.
type FastestAddr struct {
	// logger is used for logging during the process.  It is never nil.
	logger *slog.Logger

	// pinger is the dialer with predefined timeout for pinging TCP connections.
	pinger *net.Dialer

	// ipCacheLock protects ipCache.
	ipCacheLock *sync.Mutex

	// ipCache caches fastest IP addresses.
	ipCache bytecache.Interface

	// privateSubnets defines the set of private subnets that should be excluded
	// from pinging if the client is considered non-private.
	privateSubnets netutil.SubnetSet

	// pingPorts are the ports to ping on.
	pingPorts []uint

	// pingWaitTimeout is the timeout for waiting all the resolved addresses to
	// be pinged.  Any ping results received after that moment are cached, but
	// won't be used.
	pingWaitTimeout time.Duration
}

// Config contains all the fields necessary for proxy configuration.
type Config struct {
	// PrivateSubnets defines the set of private subnets that should be excluded
	// from pinging if the client is considered non-private.  It must not be nil.
	PrivateSubnets netutil.SubnetSet

	// Logger is used as the base logger for the service.  If nil,
	// [slog.Default] with [LogPrefix] is used.
	Logger *slog.Logger

	// PingWaitTimeout is the timeout for waiting all the resolved addresses to
	// be pinged.  Any ping results received after that moment are cached, but
	// won't be used.  If zero, [DefaultPingWaitTimeout] is used.
	PingWaitTimeout time.Duration
}

// New initializes a new instance of *FastestAddr.  c must be non-nil and valid.
func New(c *Config) (f *FastestAddr) {
	f = &FastestAddr{
		ipCacheLock: &sync.Mutex{},
		ipCache: bytecache.NewDefault(&bytecache.DefaultConfig{
			MaxSize: 64 * datasize.KB,
		}),
		pingPorts:      []uint{80, 443},
		pinger:         &net.Dialer{Timeout: pingTCPTimeout},
		privateSubnets: c.PrivateSubnets,
	}

	if c.PingWaitTimeout > 0 {
		f.pingWaitTimeout = c.PingWaitTimeout
	} else {
		f.pingWaitTimeout = defaultPingWaitTimeout
	}

	if c.Logger != nil {
		f.logger = c.Logger
	} else {
		f.logger = slog.Default().With(slogutil.KeyPrefix, defaultLogPrefix)
	}

	return f
}

// RequestParams is a structure that encapsulates all the parameters required for
// performing a fastest-address DNS query.
type RequestParams struct {
	// Request represents the DNS request itself.  It must not be nil and must
	// have at least one question in the [dns.Msg.Question] slice.
	Request *dns.Msg

	// Upstreams represents the list of upstream servers to query.  It must not
	// be nil or empty.  Each element must not be nil.
	Upstreams []upstream.Upstream

	// IsPrivateClient indicates whether the client making the request is within
	// a private network.  If true, private subnet IPs will not be excluded from
	// pinging.
	IsPrivateClient bool
}

// ExchangeFastest queries each specified upstream and returns the response with
// the fastest IP address.  The fastest IP address is considered to be the first
// one successfully dialed and other addresses are removed from the answer.
// params must be non-nil and valid.
func (f *FastestAddr) ExchangeFastest(
	ctx context.Context,
	params *RequestParams,
) (resp *dns.Msg, u upstream.Upstream, err error) {
	replies, err := upstream.ExchangeAll(ctx, params.Upstreams, params.Request)
	if err != nil {
		// Do not wrap the error, because it is informative enough as is.
		return nil, nil, err
	}

	host := strings.ToLower(params.Request.Question[0].Name)
	ipSet := container.NewMapSet[netip.Addr]()
	for _, r := range replies {
		for _, rr := range r.Resp.Answer {
			ip := ipFromRR(rr)

			if f.shouldAddIP(ctx, host, ip, params.IsPrivateClient) {
				ipSet.Add(ip)
			}
		}
	}

	ips := ipSet.Values()
	if pingRes := f.pingAll(ctx, host, ips); pingRes != nil {
		return f.prepareReply(pingRes, replies)
	}

	f.logger.DebugContext(ctx, "no fastest ip found, using the first response", "host", host)

	return replies[0].Resp, replies[0].Upstream, nil
}

// shouldAddIP determines whether the given IP address should be added to the
// set of candidate IPs for the fastest response.  It returns false if the IP is
// a private subnet address and the client is not within a private network.
// Otherwise, it returns true if the IP is valid and not unspecified.
func (f *FastestAddr) shouldAddIP(
	ctx context.Context,
	host string,
	ip netip.Addr,
	isPrivateClient bool,
) (ok bool) {
	if !ip.IsValid() || ip.IsUnspecified() {
		return false
	}

	unmapped := ip.Unmap()
	if !isPrivateClient && f.privateSubnets.Contains(unmapped) {
		f.logger.DebugContext(
			ctx,
			"skipping private subnet ip for non-private client",
			"ip", unmapped,
			"hostname", host,
		)

		return false
	}

	return true
}

// prepareReply converts replies into the DNS answer message according to res.
// The returned upstream is the one which replied with the fastest address.
func (f *FastestAddr) prepareReply(
	res *pingResult,
	replies []upstream.ExchangeAllResult,
) (resp *dns.Msg, u upstream.Upstream, err error) {
	ip := res.addrPort.Addr()
	for _, r := range replies {
		if hasInAns(r.Resp, ip) {
			resp = r.Resp
			u = r.Upstream

			break
		}
	}

	if resp == nil {
		f.logger.Error("found no replies, most likely this is a bug", "ip", ip)

		// TODO(d.kolyshev): Consider returning error?
		return replies[0].Resp, replies[0].Upstream, nil
	}

	filterResponseAnswer(resp, ip)

	return resp, u, nil
}

// filterResponseAnswer modifies the response message, it keeps only A and AAAA
// records with the given IP address.
func filterResponseAnswer(resp *dns.Msg, ip netip.Addr) {
	ans := make([]dns.RR, 0, len(resp.Answer))
	ipBytes := ip.AsSlice()
	for _, rr := range resp.Answer {
		switch addr := rr.(type) {
		case *dns.A:
			if addr.A.Equal(ipBytes) {
				ans = append(ans, rr)
			}
		case *dns.AAAA:
			if addr.AAAA.Equal(ipBytes) {
				ans = append(ans, rr)
			}
		default:
			ans = append(ans, rr)
		}
	}

	// Set new answer.
	resp.Answer = ans
}

// hasInAns returns true if m contains ip in its Answer section.
func hasInAns(m *dns.Msg, ip netip.Addr) (ok bool) {
	for _, rr := range m.Answer {
		respIP := ipFromRR(rr)
		if respIP == ip {
			return true
		}
	}

	return false
}

// ipFromRR returns the IP address from rr if any.
func ipFromRR(rr dns.RR) (ip netip.Addr) {
	switch rr := rr.(type) {
	case *dns.A:
		ip, _ = netutil.IPToAddr(rr.A, netutil.AddrFamilyIPv4)
	case *dns.AAAA:
		ip, _ = netutil.IPToAddr(rr.AAAA, netutil.AddrFamilyIPv6)
	}

	return ip
}
