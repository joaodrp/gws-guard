//go:build darwin

package core

import (
	"net"

	"golang.org/x/sys/unix"
)

func readPeerUID(conn net.Conn) (int, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, false
	}
	uid := -1
	known := false
	_ = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err == nil && cred != nil {
			uid = int(cred.Uid)
			known = true
		}
	})
	return uid, known
}
