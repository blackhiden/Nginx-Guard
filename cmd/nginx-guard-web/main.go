package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/logging"
	"github.com/nginx-guard/nginx-guard/internal/web"
)

const defaultListenAddress = "0.0.0.0:8080"

func main() {
	flags := flag.NewFlagSet("nginx-guard-web", flag.ExitOnError)
	assetsDirectory := flags.String("assets", "./web/dist", "built WebUI assets directory")
	listen := flags.String("listen", defaultListenAddress, "HTTP listener address (default: all IPv4 interfaces)")
	daemonSocket := flags.String("daemon-socket", "/run/nginx-guard/daemon.sock", "daemon Unix socket")
	logLevel := flags.String("log-level", "info", "structured log level")
	flags.Parse(os.Args[1:])

	if err := run(*assetsDirectory, *listen, *daemonSocket, *logLevel); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(assetsDirectory, listen, daemonSocket, logLevel string) error {
	logger, err := logging.New(logLevel, os.Stderr)
	if err != nil {
		return err
	}
	server, err := web.NewServer(listen, assetsDirectory, daemonSocket)
	if err != nil {
		return err
	}
	runtimeContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !listenerIsLoopback(listen) {
		logger.Warn("web_server_plaintext_listener", slog.String("listen", listen), slog.String("recommendation", "restrict access to trusted networks or use a TLS reverse proxy with the WebUI bound to loopback"))
	}
	logger.Info("web_server_started", slog.String("listen", listen))

	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve() }()
	select {
	case err := <-serveDone:
		return err
	case <-runtimeContext.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			return err
		}
		if err := <-serveDone; err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		logger.Info("web_server_stopped")
		return nil
	}
}

func listenerIsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
