package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/iammarco11/Wormhole/client/macos/connection"
)

func main() {
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil {
		log.Fatal("start the Wormhole helper with sudo as the macOS user who will connect")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := connection.RunHelper(ctx, uid); err != nil {
		log.Fatal(err)
	}
}
