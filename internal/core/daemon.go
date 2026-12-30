package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"
)

// ServeStdio runs the MCP server over stdin/stdout (zero-friction single-user mode).
func ServeStdio(ctx context.Context, srv *mcp.Server) error {
	return srv.Run(ctx, &mcp.StdioTransport{})
}

// ServeUnixSocket listens on a Unix domain socket (mode 0660) and serves an
// independent MCP session per accepted client connection.
func ServeUnixSocket(ctx context.Context, socketPath string, makeServer func(peerUID int) *mcp.Server, audit *AuditLogger) error {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return fmt.Errorf("create socket dir: %w", err)
	}
	// M6: Verify path is actually a Unix socket before removing stale socket.
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to remove non-socket path %s", socketPath)
		}
		probe, dialErr := net.Dial("unix", socketPath)
		if dialErr == nil {
			_ = probe.Close()
			return fmt.Errorf("socket %s is already active", socketPath)
		}
		if rmErr := os.Remove(socketPath); rmErr != nil {
			return fmt.Errorf("remove stale socket %s: %w", socketPath, rmErr)
		}
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	// Go's net.UnixListener unlinks its socket on Close() (SetUnlinkOnClose defaults to true).
	// Do not call os.Remove(socketPath) after wg.Wait(), which could delete a replacement daemon's socket.
	defer func() {
		_ = ln.Close()
	}()
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return fmt.Errorf("chmod socket %s: %w", socketPath, err)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		peerUID := readPeerUID(conn)
		audit.Log(AuditEvent{
			Service: "daemon",
			Tool:    "connect",
			Outcome: "accepted",
			PeerUID: peerUID,
		})
		wg.Add(1)
		go func(c net.Conn, uid int) {
			defer wg.Done()
			defer c.Close()
			srv := makeServer(uid)
			_ = srv.Run(ctx, &mcp.IOTransport{Reader: c, Writer: c})
		}(conn, peerUID)
	}
	wg.Wait()
	return nil
}

func readPeerUID(conn net.Conn) int {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && cred != nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}

// ConnectUnixSocket bridges stdin/stdout to a running gws-guard Unix domain socket daemon.
// Used as the thin, unprivileged stdio adapter inside OpenBot's container or Hermes.
func ConnectUnixSocket(ctx context.Context, socketPath string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return fmt.Errorf("connect to gws-guard socket %s: %w", socketPath, err)
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, os.Stdin)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(os.Stdout, conn)
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
}
