// Command silencio runs the TLS content filter: it reads the settings and starts apiserver.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/technoamaniac/silencio/internal/apiserver"
	"github.com/technoamaniac/silencio/internal/apiserver/config"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/transform/builtin"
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
	case "hash-password":
		if err := hashPassword(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "silencio:", err)
			os.Exit(1)
		}
	case "validate":
		if err := validate(os.Args[2:]); err != nil {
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
		fmt.Fprintln(os.Stderr, "usage: silencio serve | silencio validate [ruleset file or directory...] | silencio health | silencio hash-password | silencio help | silencio version\nsettings come from SILENCIO_* variables and a .env file; run \"silencio help\" for the list")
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

// validate checks the rulesets at paths, or, given none, the settings and the local rulesets they name (downloads are checked as they arrive), without starting silencio.
func validate(paths []string) error {
	if len(paths) == 0 {
		cfg, err := config.Load(os.Environ())
		if err != nil {
			return err
		}

		paths = []string{cfg.RulesetDir}
	}

	return source.Validate(os.Stdout, ruleset.NewLoader(builtin.Registry()), paths...)
}

// hashPassword writes the hash of the password on in's first line, for SILENCIO_ADMIN_PASSWORD_HASH, and refuses a terminal, so the password is piped in, as docker login --password-stdin takes one, and never shows on screen.
func hashPassword(in *os.File, out io.Writer) error {
	if info, err := in.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		return errors.New(`pipe the password in, so it doesn't show as you type: read -rs PASSWORD; printf '%s\n' "$PASSWORD" | silencio hash-password`)
	}

	lines := bufio.NewScanner(in)
	lines.Scan()
	if err := lines.Err(); err != nil {
		return fmt.Errorf("reading the password: %w", err)
	}

	var admin models.User
	if err := admin.SetPassword(lines.Text()); err != nil {
		return err
	}

	_, err := fmt.Fprintln(out, admin.PasswordHash)

	return err
}
