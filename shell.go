package main

import "fmt"

type ShellInfo struct {
	Role     string `json:"role"`
	Platform string `json:"platform"`
}

type Shell struct {
	info ShellInfo
}

func newShell(goos string) (*Shell, error) {
	switch goos {
	case "windows":
		return &Shell{info: ShellInfo{Role: "Host", Platform: "Windows"}}, nil
	case "darwin":
		return &Shell{info: ShellInfo{Role: "Client", Platform: "macOS"}}, nil
	default:
		return nil, fmt.Errorf("unsupported platform %q: Wormhole runs on Windows and macOS", goos)
	}
}

func (s *Shell) Info() ShellInfo {
	return s.info
}
