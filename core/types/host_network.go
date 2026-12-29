package types

type HostNetwork struct {
	LANEndpoint    string `json:"lanEndpoint"`
	PublicEndpoint string `json:"publicEndpoint"`
	RouterIP       string `json:"routerIp"`
	WANIP          string `json:"wanIp"`
	Mapping        string `json:"mapping"`
	Detail         string `json:"detail"`
}
