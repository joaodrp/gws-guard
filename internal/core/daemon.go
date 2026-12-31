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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxDaemonSessions = 64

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
	// Verify path is actually a Unix socket before removing stale socket.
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

	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go func() {
		<-sctx.Done()
		_ = ln.Close()
	}()

	sem := make(chan struct{}, maxDaemonSessions)
	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		peerUID, knownUID := readPeerUID(conn)
		var uidPtr *int
		if knownUID {
			uidPtr = IntPtr(peerUID)
		}
		select {
		case sem <- struct{}{}:
		default:
			audit.Log(AuditEvent{
				Service: "daemon",
				Tool:    "connect",
				Outcome: "rejected",
				Reason:  "max_sessions_exceeded",
				PeerUID: uidPtr,
			})
			_ = conn.Close()
			continue
		}
		audit.Log(AuditEvent{
			Service: "daemon",
			Tool:    "connect",
			Outcome: "accepted",
			PeerUID: uidPtr,
		})
		wg.Add(1)
		go func(c net.Conn, uid int) {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			srv := makeServer(uid)
			_ = srv.Run(ctx, &mcp.IOTransport{Reader: c, Writer: c})
		}(conn, peerUID)
	}
	wg.Wait()
	return nil
}

// ConnectUnixSocket bridges stdin/stdout to a running gws-guard Unix domain socket daemon.
// Used as the thin, unprivileged stdio adapter for containers and CLI/MCP agents.
func ConnectUnixSocket(ctx context.Context, socketPath string) error {
	return ConnectUnixSocketIO(ctx, socketPath, os.Stdin, os.Stdout)
}

// ConnectUnixSocketIO bridges an arbitrary reader/writer pair to a gws-guard UDS daemon.
// On input EOF it half-closes the write side of the socket and continues draining responses.
func ConnectUnixSocketIO(ctx context.Context, socketPath string, in io.Reader, out io.Writer) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return fmt.Errorf("connect to gws-guard socket %s: %w", socketPath, err)
	}
	defer conn.Close()

	bctx, bcancel := context.WithCancel(ctx)
	defer bcancel()
	go func() {
		<-bctx.Done()
		_ = conn.Close()
	}()

	go func() {
		_, _ = io.Copy(conn, in)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()

	readErrCh := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, conn)
		readErrCh <- err
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-readErrCh:
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
}
