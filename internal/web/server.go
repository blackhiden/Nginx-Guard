// Package web serves unprivileged WebUI static assets.
package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Server is a loopback-only static WebUI server.
type Server struct {
	listener   net.Listener
	httpServer *http.Server
}

// NewServer creates a static-asset server that only accepts loopback listeners.
func NewServer(listen, assetsDirectory string) (*Server, error) {
	if err := validateLoopbackListener(listen); err != nil {
		return nil, err
	}
	info, err := os.Stat(assetsDirectory)
	if err != nil {
		return nil, fmt.Errorf("inspect WebUI assets: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("WebUI assets path must be a directory")
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen for WebUI: %w", err)
	}

	return &Server{
		listener: listener,
		httpServer: &http.Server{
			Handler:           newHandler(assetsDirectory),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		},
	}, nil
}

// Serve blocks until Shutdown closes the server or an error occurs.
func (server *Server) Serve() error {
	err := server.httpServer.Serve(server.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve WebUI: %w", err)
}

// Shutdown gracefully stops the server.
func (server *Server) Shutdown(ctx context.Context) error {
	return server.httpServer.Shutdown(ctx)
}

func newHandler(assetsDirectory string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(`{"state":"ready"}`))
	})
	mux.Handle("GET /", spaHandler(assetsDirectory))
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api" || strings.HasPrefix(request.URL.Path, "/api/") {
			http.NotFound(writer, request)
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func spaHandler(assetsDirectory string) http.Handler {
	fileServer := http.FileServer(http.Dir(assetsDirectory))
	indexPath := filepath.Join(assetsDirectory, "index.html")
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path := filepath.Clean(request.URL.Path)
		if path != "/" {
			candidate := filepath.Join(assetsDirectory, path)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				fileServer.ServeHTTP(writer, request)
				return
			}
		}
		http.ServeFile(writer, request, indexPath)
	})
}

func validateLoopbackListener(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("parse WebUI listen address: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	address := net.ParseIP(host)
	if address == nil || !address.IsLoopback() {
		return errors.New("WebUI listener must bind to a loopback address")
	}
	return nil
}
