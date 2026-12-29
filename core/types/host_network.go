package types

type HostNetwork struct {
	LANEndpoint    string `json:"lanEndpoint"`
	PublicEndpoint string `json:"publicEndpoint"`
	WANIP          string `json:"wanIp"`
	Mapping        string `json:"mapping"`
	Detail         string `json:"detail"`
}
