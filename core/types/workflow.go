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
	ConnectionDisconnected = "disconnected"
	ConnectionConnected    = "connected"
	ConnectionFailed       = "failed"
)

type DemoConnection struct {
	Endpoint string `json:"endpoint"`
	Failure  string `json:"failure"`
}

type DeviceProfile struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

type WorkflowState struct {
	Hosting      string         `json:"hosting"`
	PeerApproval string         `json:"peerApproval"`
	Connection   string         `json:"connection"`
	Host         HostSession    `json:"host"`
	Client       ClientPairing  `json:"client"`
	Demo         DemoConnection `json:"demo"`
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
