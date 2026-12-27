// Command pantech-tunnel-edge is the Pantech Tunnel edge: it serves
// tunnels' visitors over HTTPS and accepts the clients that carry them.
//
//	pantech-tunnel-edge [-settings /etc/pantech-tunnel-edge/settings.json] [-check] [-version]
//
// SIGHUP reloads the limits and fetches certificates again; SIGTERM drains
// visitors for up to 30 s and stops.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/pantech-dynamics/pantech-tunnel/internal/edge"
	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

func main() {
	os.Exit(run())
}

func run() int {
	settingsPath := flag.String("settings", "/etc/pantech-tunnel-edge/settings.json", "settings file")
	check := flag.Bool("check", false, "check the settings and token, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("pantech-tunnel-edge", version.Version)
		return 0
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("service", "pantech-tunnel-edge", "version", version.Version)
	settings, err := edge.LoadSettings(*settingsPath)
	if err != nil {
		log.Error("invalid settings", "error", err)
		return 2
	}
	token, err := settings.ReadToken()
	if err != nil {
		log.Error("invalid token", "error", err)
		return 2
	}
	if *check {
		fmt.Println("settings and token are valid")
		return 0
	}
	e, err := edge.New(edge.Options{Settings: settings, Token: token, Log: log})
	if err != nil {
		log.Error("cannot start", "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			s, err := edge.LoadSettings(*settingsPath)
			if err == nil {
				err = e.Reload(s)
			}
			if err != nil {
				log.Error("reload refused; the running settings stay", "error", err)
			}
		}
	}()
	if err := e.Run(ctx); err != nil {
		log.Error("edge failed", "error", err)
		return 1
	}
	return 0
}
