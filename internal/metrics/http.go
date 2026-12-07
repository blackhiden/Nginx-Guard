package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Provider supplies daemon-owned metrics and readiness snapshots.
type Provider interface {
	MetricsSnapshot(context.Context) Snapshot
	Readiness(context.Context) Readiness
}

// Server exposes loopback-only liveness, readiness, and metrics routes.
type Server struct {
	listener   net.Listener
	httpServer *http.Server
}

// NewServer creates a local operational endpoint. It refuses non-loopback listeners.
func NewServer(listen string, provider Provider) (*Server, error) {
	if err := validateLoopbackListener(listen); err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, errors.New("metrics provider is required")
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen for metrics: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(writer http.ResponseWriter, _ *http.Request) {
		writeHealth(writer, http.StatusOK, map[string]any{"state": "live"})
	})
	mux.HandleFunc("GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
		readiness := provider.Readiness(request.Context())
		status := http.StatusOK
		if !readiness.Ready {
			status = http.StatusServiceUnavailable
		}
		writeHealth(writer, status, readiness)
	})
	mux.HandleFunc("GET /metrics", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		writer.Header().Set("Cache-Control", "no-store")
		if err := Render(writer, provider.MetricsSnapshot(request.Context())); err != nil {
			return
		}
	})
	return &Server{
		listener: listener,
		httpServer: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		},
	}, nil
}

// Serve blocks until Shutdown closes the endpoint or an error occurs.
func (server *Server) Serve() error {
	err := server.httpServer.Serve(server.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve metrics endpoint: %w", err)
}

// Shutdown stops accepting operational endpoint requests.
func (server *Server) Shutdown(ctx context.Context) error {
	return server.httpServer.Shutdown(ctx)
}

func validateLoopbackListener(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("parse metrics listen address: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.IsLoopback() {
		return errors.New("metrics listener must bind to a loopback address")
	}
	return nil
}

func writeHealth(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
