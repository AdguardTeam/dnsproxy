//go:build windows

package netutil

import (
	"fmt"
	"syscall"

	"github.com/AdguardTeam/golibs/errors"
	"golang.org/x/sys/windows"
)

// defaultListenControl is the default [netutil.ControlFunc] implementation.  On
// windows it sets SO_RCVBUF, if configured.  c must not be nil.
func (lc listenControl) defaultListenControl(_, _ string, c syscall.RawConn) (err error) {
	if lc.rcvBufSize <= 0 {
		return nil
	}

	var opErr error
	err = c.Control(func(fd uintptr) {
		opErr = windows.SetsockoptInt(
			windows.Handle(fd),
			windows.SOL_SOCKET,
			windows.SO_RCVBUF,
			lc.rcvBufSize,
		)
		if opErr != nil {
			opErr = fmt.Errorf("setting SO_RCVBUF: %w", opErr)
		}
	})

	return errors.WithDeferred(opErr, err)
}
