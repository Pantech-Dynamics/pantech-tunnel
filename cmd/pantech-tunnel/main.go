// Command pantech-tunnel shares a service on this machine at a public
// HTTPS address through Pantech Tunnel.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/pantech-dynamics/pantech-tunnel/internal/client"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := client.Main(ctx, os.Args[1:], client.DefaultEnv())
	stop()
	os.Exit(code)
}
