package main

import (
	"embed"
	"log"
	"runtime"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var frontend embed.FS

func main() {
	shell, err := newShell(runtime.GOOS)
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
	})
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Wormhole " + shell.info.Role,
		Width:            680,
		Height:           460,
		MinWidth:         360,
		MinHeight:        320,
		BackgroundColour: application.NewRGB(15, 20, 28),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
