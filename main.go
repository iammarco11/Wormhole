package main

import (
	"embed"
	"log"
	"os"
	"runtime"

	"github.com/iammarco11/Wormhole/core"
	"github.com/iammarco11/Wormhole/pairing"
	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var frontend embed.FS

func main() {
	configDir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	pairingRoot, err := pairing.ConfigRoot(configDir)
	if err != nil {
		log.Fatal(err)
	}
	shell, err := core.NewShell(runtime.GOOS, configDir, pairingRoot)
	if err != nil {
		log.Fatal(err)
	}

	app := application.New(application.Options{
		Name:     "Wormhole",
		Services: []application.Service{application.NewService(shell)},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(frontend),
		},
		Mac: application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "com.iammarco11.wormhole." + shell.Info().Role,
		},
	})
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Wormhole " + shell.Info().Role,
		Width:            680,
		Height:           460,
		MinWidth:         360,
		MinHeight:        320,
		BackgroundColour: application.NewRGB(0, 0, 0),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
