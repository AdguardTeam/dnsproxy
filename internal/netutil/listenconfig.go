package netutil

import (
	"log/slog"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/netutil"
)

// NewListenConfig returns new listen config with given control config.  If
// [netutil.NewListenConfigWithOOB] is not supported on current platform, it
// falls back to [netutil.NewListenConfig].
//
// TODO(a.garipov): Add an option to not set SO_REUSEPORT on Unix to prevent
// issues with OpenWrt.
//
// See https://github.com/AdguardTeam/AdGuardHome/issues/5872.
func NewListenConfig(conf *netutil.ControlConfig) (lc netutil.ListenConfig, err error) {
	lc, err = netutil.NewListenConfigWithOOB(conf)

	if errors.Is(err, errors.ErrUnsupported) {
		return netutil.NewListenConfig(conf), nil
	}

	// Don't wrap the error because it's informative enough as is.
	return lc, err
}

// DefaultControl returns default control config which sets SO_REUSEADDR,
// SO_REUSEPORT, and, if rcvBufSize is positive, SO_RCVBUF.  l must not be nil.
//
// NOTE: On windows it sets only SO_RCVBUF, because SO_REUSEADDR and
// SO_REUSEPORT are not supported for this platform.
func DefaultControl(l *slog.Logger, rcvBufSize int) (conf *netutil.ControlConfig) {
	return &netutil.ControlConfig{
		Control: listenControl{
			logger:     l,
			rcvBufSize: rcvBufSize,
		}.defaultListenControl,
	}
}

// listenControl is a wrapper struct with logger and socket options.
type listenControl struct {
	logger     *slog.Logger
	rcvBufSize int
}
