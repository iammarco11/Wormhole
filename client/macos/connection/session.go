package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

const (
	handshakeTimeout = 15 * time.Second
	AttemptTimeout   = handshakeTimeout + 30*time.Second
	cleanupTimeout   = 5 * time.Second
)

type Session interface {
	Done() <-chan struct{}
	Err() error
	Close() error
}

type Dialer func(context.Context, tunnel.Keys, netip.AddrPort) (Session, error)

type request struct {
	PrivateKey string `json:"privateKey"`
	PeerKey    string `json:"peerKey"`
	Endpoint   string `json:"endpoint"`
}

type response struct {
	Error      string `json:"error,omitempty"`
	Canceled   bool   `json:"canceled,omitempty"`
	Retryable  bool   `json:"retryable,omitempty"`
	CleanupErr bool   `json:"cleanupFailed,omitempty"`
}

type retryableError struct{ error }
type cleanupError struct{ error }

func CanRetry(err error) bool {
	var transient retryableError
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &transient)
}

func CleanupFailed(err error) bool {
	var cleanup cleanupError
	return errors.As(err, &cleanup)
}

func responseFor(err error) response {
	if err == nil {
		return response{}
	}
	return response{Error: err.Error(), Canceled: errors.Is(err, context.Canceled), CleanupErr: CleanupFailed(err), Retryable: CanRetry(err)}
}

func (reply response) err() error {
	if reply.Error == "" {
		return nil
	}
	err := errors.New(reply.Error)
	if reply.CleanupErr {
		return cleanupError{err}
	}
	if reply.Canceled {
		return context.Canceled
	}
	if reply.Retryable {
		return retryableError{err}
	}
	return err
}

type session struct {
	socket *net.UnixConn
	done   chan struct{}
	err    error // Read only after done is closed.
}

func socketPath(uid int) string {
	return fmt.Sprintf("/var/run/wormhole-client-%d.sock", uid)
}

func DialHelper(ctx context.Context, keys tunnel.Keys, endpoint netip.AddrPort) (Session, error) {
	return dial(ctx, socketPath(os.Getuid()), keys, endpoint)
}

func dial(ctx context.Context, path string, keys tunnel.Keys, endpoint netip.AddrPort) (Session, error) {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("the Wormhole tunnel helper is unavailable. Start it with administrator privileges")
	}
	socket := conn.(*net.UnixConn)
	transferred := false
	defer func() {
		if !transferred {
			_ = socket.Close()
		}
	}()

	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = socket.SetDeadline(time.Now().Add(cleanupTimeout))
		// EOF cancels startup on the helper. Retain the read side for its cleanup report.
		_ = socket.CloseWrite()
		close(canceled)
	})
	defer stop()
	req := request{PrivateKey: keys.Private.String(), PeerKey: keys.Peer.String(), Endpoint: endpoint.String()}
	if err := json.NewEncoder(socket).Encode(req); err != nil {
		if ctx.Err() != nil {
			return nil, cleanupError{errors.New("the tunnel helper did not confirm startup cleanup")}
		}
		return nil, errors.New("could not submit the tunnel request")
	}

	var initial response
	replies := json.NewDecoder(io.LimitReader(socket, 4096))
	if err := replies.Decode(&initial); err != nil {
		return nil, cleanupError{errors.New("the tunnel helper did not confirm startup cleanup")}
	}
	if !stop() {
		<-canceled
	}

	if err := initial.err(); err != nil {
		if ctx.Err() != nil && (initial.Canceled || initial.Retryable) && !initial.CleanupErr {
			return nil, ctx.Err()
		}
		return nil, err
	}
	active := &session{socket: socket, done: make(chan struct{})}
	transferred = true
	go func() {
		defer close(active.done)
		defer socket.Close()
		var ended response
		if err := replies.Decode(&ended); err != nil {
			active.err = cleanupError{errors.New("the tunnel helper did not confirm macOS cleanup")}
		} else {
			active.err = ended.err()
		}
	}()
	if ctx.Err() != nil {
		if err := active.Close(); CleanupFailed(err) {
			return nil, err
		}
		return nil, ctx.Err()
	}
	return active, nil
}

func (active *session) Done() <-chan struct{} {
	return active.done
}

func (active *session) Err() error {
	select {
	case <-active.done:
		return active.err
	default:
		return nil
	}
}

func (active *session) Close() error {
	// The helper may already have closed the socket. Its final response is authoritative.
	_ = active.socket.CloseWrite()
	timer := time.NewTimer(cleanupTimeout)
	defer timer.Stop()
	select {
	case <-active.done:
		return active.Err()
	case <-timer.C:
		_ = active.socket.Close()
		return cleanupError{errors.New("the tunnel helper did not confirm disconnect")}
	}
}
