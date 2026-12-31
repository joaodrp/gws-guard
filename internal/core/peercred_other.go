//go:build !linux && !darwin

package core

import "net"

func readPeerUID(net.Conn) (int, bool) {
	return -1, false
}
