package connection

import (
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

const handshakeTimeout = 15 * time.Second

type Session interface {
	Done() <-chan struct{}
	Close() error
}

type Dialer func(tunnel.Keys, netip.AddrPort) (Session, error)

type request struct {
	PrivateKey string `json:"privateKey"`
	PeerKey    string `json:"peerKey"`
	Endpoint   string `json:"endpoint"`
}

type response struct {
	Error string `json:"error,omitempty"`
}

type session struct {
	socket *net.UnixConn
	done   chan struct{}
	err    error // Read only after done is closed.
}

func socketPath(uid int) string {
	return fmt.Sprintf("/var/run/wormhole-client-%d.sock", uid)
}

func DialHelper(keys tunnel.Keys, endpoint netip.AddrPort) (Session, error) {
	return dial(socketPath(os.Getuid()), keys, endpoint)
}

func dial(path string, keys tunnel.Keys, endpoint netip.AddrPort) (Session, error) {
	address := &net.UnixAddr{Name: path, Net: "unix"}
	socket, err := net.DialUnix("unix", nil, address)
	if err != nil {
		return nil, errors.New("the Wormhole tunnel helper is unavailable. Start it with administrator privileges")
	}
	if err := socket.SetDeadline(time.Now().Add(handshakeTimeout + 30*time.Second)); err != nil {
		socket.Close()
		return nil, err
	}
	req := request{PrivateKey: keys.Private.String(), PeerKey: keys.Peer.String(), Endpoint: endpoint.String()}
	if err := json.NewEncoder(socket).Encode(req); err != nil {
		socket.Close()
		return nil, errors.New("could not submit the tunnel request")
	}

	var result response
	replies := json.NewDecoder(io.LimitReader(socket, 2048))
	if err := replies.Decode(&result); err != nil {
		socket.Close()
		return nil, errors.New("the tunnel helper stopped responding")
	}
	if result.Error != "" {
		// The helper reports startup errors only after closing its tunnel.
		socket.Close()
		return nil, errors.New(result.Error)
	}
	if err := socket.SetDeadline(time.Time{}); err != nil {
		socket.Close()
		return nil, err
	}

	active := &session{socket: socket, done: make(chan struct{})}
	go func() {
		defer close(active.done)
		defer socket.Close()
		var ended response
		if err := replies.Decode(&ended); err != nil {
			active.err = errors.New("the tunnel helper did not confirm macOS cleanup")
		} else if ended.Error != "" {
			active.err = errors.New(ended.Error)
		}
	}()
	return active, nil
}

func (active *session) Done() <-chan struct{} {
	return active.done
}

func (active *session) Close() error {
	// The helper may already have closed the socket. Its final response is authoritative.
	_ = active.socket.CloseWrite()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-active.done:
		return active.err
	case <-timer.C:
		active.socket.Close()
		return errors.New("the tunnel helper did not confirm disconnect")
	}
}

func Failure(active Session) string {
	if active, ok := active.(*session); ok {
		select {
		case <-active.done:
			if active.err != nil {
				return active.err.Error()
			}
		default:
		}
	}
	return "the tunnel helper disconnected"
}
