//go:build cgo

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/iammarco11/Wormhole/client/macos/connection"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := connection.RunHelper(ctx); err != nil {
		log.Fatal(err)
	}
}
