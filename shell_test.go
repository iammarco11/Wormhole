package main

import "testing"

func TestShellInfo(t *testing.T) {
	for _, tc := range []struct {
		goos string
		want ShellInfo
	}{
		{goos: "windows", want: ShellInfo{Role: "Host", Platform: "Windows"}},
		{goos: "darwin", want: ShellInfo{Role: "Client", Platform: "macOS"}},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			shell, err := newShell(tc.goos, t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if got := shell.Info(); got != tc.want {
				t.Errorf("Info() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	if _, err := newShell("linux", t.TempDir(), t.TempDir()); err == nil {
		t.Fatal("expected an error for an unsupported platform")
	}
}
