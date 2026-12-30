package service

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.org/x/sys/windows"
)

const tunnelName = tunnel.WindowsAdapter

func legacyPaths() (configPath, wireguardEXE string, err error) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", "", err
	}
	return filepath.Join(programFiles, "Wormhole Tunnel", tunnelName+".conf.dpapi"),
		filepath.Join(programFiles, "WireGuard", "wireguard.exe"), nil
}

func serviceConfigPath() (string, error) {
	legacy, _, err := legacyPaths()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(legacy), "userspace.dpapi"), nil
}

func saveTunnelConfig(path string, keys tunnel.Keys) error {
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("unsafe Wormhole service configuration directory")
	}
	// LocalSystem reads the file at boot. Only administrators can change the service configuration.
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}

	data, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	defer clear(data)
	input := windows.DataBlob{Size: uint32(len(data)), Data: unsafe.SliceData(data)}
	var output windows.DataBlob
	description, err := windows.UTF16PtrFromString(tunnelName)
	if err != nil {
		return err
	}
	if err := windows.CryptProtectData(&input, description, nil, 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &output); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	return config.WriteLocalFile(path, unsafe.Slice(output.Data, int(output.Size)), false)
}

func loadTunnelConfig(path string) (tunnel.Keys, error) {
	var keys tunnel.Keys
	protected, err := os.ReadFile(path)
	if err != nil {
		return keys, err
	}
	input := windows.DataBlob{Size: uint32(len(protected)), Data: unsafe.SliceData(protected)}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, nil, 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return keys, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	data := unsafe.Slice(output.Data, int(output.Size))
	defer clear(data)
	err = json.Unmarshal(data, &keys)
	return keys, err
}
