package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/control"
	"github.com/nginx-guard/nginx-guard/internal/logging"
)

const defaultConfigPath = "/etc/nginx-guard/config.yaml"

func main() {
	flags := flag.NewFlagSet("nginx-guardd", flag.ExitOnError)
	configPath := flags.String("config", defaultConfigPath, "configuration file")
	flags.Parse(os.Args[1:])

	if err := run(*configPath); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	configuration, err := config.Load(configPath)
	if err != nil {
		return err
	}
	logger, err := logging.New(configuration.Runtime.LogLevel, os.Stderr)
	if err != nil {
		return err
	}

	runtimeContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	daemon, err := app.New(runtimeContext, configuration)
	if err != nil {
		return err
	}
	defer daemon.Close()
	if err := daemon.Start(runtimeContext); err != nil {
		return err
	}
	server, err := control.NewServer(configuration.Runtime.Socket, daemon, control.PeerPolicy{ControlUIDs: configuration.Runtime.ControlUIDs, WebUIDs: configuration.Runtime.WebUIDs})
	if err != nil {
		return err
	}
	logger.Info("daemon_started", slog.String("mode", configuration.Runtime.Mode), slog.String("socket", configuration.Runtime.Socket))

	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve() }()

	select {
	case err := <-serveDone:
		return err
	case <-runtimeContext.Done():
		logger.Info("daemon_stopping")
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			return err
		}
		if err := <-serveDone; err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		logger.Info("daemon_stopped")
		return nil
	}
}
