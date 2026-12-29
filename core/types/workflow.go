package types

const (
	HostingStopped = "stopped"
	HostingActive  = "hosting"
	PeerUnpaired   = "unpaired"
	PeerPending    = "pending"
	PeerApproved   = "approved"
	PeerTrusted    = "trusted"
)

const (
	ConnectionDisconnected  = "disconnected"
	ConnectionConnecting    = "connecting"
	ConnectionConnected     = "connected"
	ConnectionReconnecting  = "reconnecting"
	ConnectionDisconnecting = "disconnecting"
	ConnectionFailed        = "failed"
)

type ClientTunnel struct {
	Endpoint     string `json:"endpoint"`
	Failure      string `json:"failure"`
	RetryAttempt int    `json:"retryAttempt"`
	RetryLimit   int    `json:"retryLimit"`
	RetryAt      int64  `json:"retryAt"`
}

func ConnectionActive(state string) bool {
	switch state {
	case ConnectionConnecting, ConnectionConnected, ConnectionReconnecting, ConnectionDisconnecting:
		return true
	default:
		return false
	}
}

type DeviceProfile struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

type WorkflowState struct {
	Hosting      string        `json:"hosting"`
	PeerApproval string        `json:"peerApproval"`
	Connection   string        `json:"connection"`
	Host         HostSession   `json:"host"`
	Client       ClientPairing `json:"client"`
	Tunnel       ClientTunnel  `json:"tunnel"`
}

type HostSession struct {
	PeerName        string `json:"peerName"`
	PeerFingerprint string `json:"peerFingerprint"`
}

type HostKeyReview struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type ClientPairing struct {
	HostName        string        `json:"hostName"`
	Endpoint        string        `json:"endpoint"`
	HostFingerprint string        `json:"hostFingerprint"`
	Response        string        `json:"response"`
	Review          HostKeyReview `json:"review"`
}
