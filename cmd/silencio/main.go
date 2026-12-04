// Command silencio runs the TLS content filter: it reads the settings and starts apiserver.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/technoamaniac/silencio/internal/apiserver"
	"github.com/technoamaniac/silencio/internal/apiserver/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	command := ""
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	switch command {
	case "version":
		fmt.Println(version)
	case "health":
		if err := health(); err != nil {
			fmt.Fprintln(os.Stderr, "silencio:", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		fmt.Print(config.Usage())
	case "serve":
		cfg, err := config.Load(os.Environ())
		if err != nil {
			fmt.Fprintln(os.Stderr, "silencio:", err)
			os.Exit(2)
		}

		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		srv, err := apiserver.New(ctx, cfg, log, version)
		if err == nil {
			err = srv.Run(ctx)
		}

		if err != nil {
			log.Error("silencio stopped", "err", err)
			stop()
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: silencio serve | silencio health | silencio help | silencio version\nsettings come from SILENCIO_* variables and a .env file; run \"silencio help\" for the list")
		os.Exit(2)
	}
}

// health checks that a silencio started from the same settings is listening, as a container runtime's health check.
func health() error {
	cfg, err := config.Load(os.Environ())
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return apiserver.Health(ctx, cfg)
}
