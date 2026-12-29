package connection

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

func serve(ctx context.Context, listener *net.UnixListener, handle requestHandler) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer listener.Close()

	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	var active sync.Mutex
	for {
		socket, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		workers.Go(func() {
			defer socket.Close()
			if !active.TryLock() {
				_ = socket.SetWriteDeadline(time.Now().Add(time.Second))
				_ = json.NewEncoder(socket).Encode(response{Error: "a Wormhole tunnel is already active"})
				return
			}
			defer active.Unlock()
			serveSession(ctx, socket, handle)
		})
	}
}

func serveSession(ctx context.Context, socket *net.UnixConn, handle requestHandler) {
	_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	var req request
	decoder := json.NewDecoder(io.LimitReader(socket, 2048))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		_ = socket.SetWriteDeadline(time.Now().Add(time.Second))
		_ = json.NewEncoder(socket).Encode(response{Error: "invalid tunnel request"})
		return
	}

	_ = socket.SetReadDeadline(time.Time{})
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The desktop holds this connection open while it owns the tunnel.
	go func() {
		var extra [1]byte
		_, _ = socket.Read(extra[:])
		cancel()
	}()
	active, err := handle(sessionCtx, req)
	_ = socket.SetWriteDeadline(time.Now().Add(time.Second))
	if err != nil {
		_ = json.NewEncoder(socket).Encode(responseFor(err))
		return
	}
	if err := sessionCtx.Err(); err != nil {
		if cleanup := active.close(); cleanup != nil {
			err = cleanupError{cleanup}
		}
		_ = json.NewEncoder(socket).Encode(responseFor(err))
		return
	}
	if err := json.NewEncoder(socket).Encode(response{}); err != nil {
		_ = active.close()
		return
	}
	select {
	case <-sessionCtx.Done():
	case err = <-active.lost:
	}
	if cleanup := active.close(); cleanup != nil {
		err = cleanupError{cleanup}
	}
	_ = socket.SetWriteDeadline(time.Now().Add(time.Second))
	_ = json.NewEncoder(socket).Encode(responseFor(err))
}

func listen(path string) (*net.UnixListener, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("could not open the Wormhole helper socket")
	}
	return listener, nil
}
