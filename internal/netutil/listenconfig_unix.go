//go:build unix

package netutil

import (
	"fmt"
	"syscall"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"golang.org/x/sys/unix"
)

// defaultListenControl is the default [netutil.ControlFunc] implementation.  On
// Unix it sets SO_REUSEADDR, SO_REUSEPORT, and, if configured, SO_RCVBUF.  c
// must not be nil.
func (lc listenControl) defaultListenControl(_, _ string, c syscall.RawConn) (err error) {
	var opErr error
	err = c.Control(func(fd uintptr) {
		opErr = lc.setSockOpts(int(fd))
	})

	return errors.WithDeferred(opErr, err)
}

// setSockOpts sets the socket options on fd.
func (lc listenControl) setSockOpts(fd int) (err error) {
	err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err != nil {
		return fmt.Errorf("setting SO_REUSEADDR: %w", err)
	}

	err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	if err != nil {
		if !errors.Is(err, unix.ENOPROTOOPT) {
			return fmt.Errorf("setting SO_REUSEPORT: %w", err)
		}

		// Some Linux OSs do not seem to support SO_REUSEPORT, including some
		// varieties of OpenWrt.  Issue a warning.
		lc.logger.Warn("SO_REUSEPORT not supported", slogutil.KeyError, err)
	}

	if lc.rcvBufSize <= 0 {
		return nil
	}

	err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, lc.rcvBufSize)
	if err != nil {
		return fmt.Errorf("setting SO_RCVBUF: %w", err)
	}

	return nil
}
