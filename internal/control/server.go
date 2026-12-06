package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
)

// ReadService defines the read-only application services used by this foundation.
type ReadService interface {
	Status(context.Context) (app.Status, error)
	Sources(context.Context) ([]app.SourceStatus, error)
	Events(context.Context, app.EventFilter) ([]app.EventSummary, error)
	PolicyStatus(context.Context) (app.PolicyStatus, error)
	Decisions(context.Context, app.DecisionFilter) ([]app.DecisionSummary, error)
	Diagnostics(context.Context) (app.Diagnostics, error)
	FirewallStatus(context.Context) firewall.Status
	FirewallPlan(context.Context) firewall.PlanResult
}

// Server serves the versioned daemon control API on a Unix domain socket.
type Server struct {
	socketPath string
	listener   net.Listener
	httpServer *http.Server
}

// NewServer starts a read-only control server. The caller must call Shutdown.
func NewServer(socketPath string, service ReadService) (*Server, error) {
	if err := prepareSocketPath(socketPath); err != nil {
		return nil, err
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		listener.Close()
		return nil, fmt.Errorf("set control socket permissions: %w", err)
	}

	return &Server{
		socketPath: socketPath,
		listener:   listener,
		httpServer: &http.Server{
			Handler:           newHandler(service),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		},
	}, nil
}

// Serve blocks until Shutdown closes the control server or it encounters an error.
func (server *Server) Serve() error {
	err := server.httpServer.Serve(server.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve control API: %w", err)
}

// Shutdown stops accepting requests and removes only the socket created by this server.
func (server *Server) Shutdown(ctx context.Context) error {
	shutdownError := server.httpServer.Shutdown(ctx)
	removeError := removeSocket(server.socketPath)
	return errors.Join(shutdownError, removeError)
}

func newHandler(service ReadService) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(statusPath, getOnly(func(request *http.Request) (any, error) {
		status, err := service.Status(request.Context())
		return StatusResponse{Status: status}, err
	}))
	mux.HandleFunc(sourcesPath, getOnly(func(request *http.Request) (any, error) {
		sources, err := service.Sources(request.Context())
		return SourcesResponse{Sources: sources}, err
	}))
	mux.HandleFunc(eventsPath, getOnly(func(request *http.Request) (any, error) {
		filter, err := parseEventFilter(request)
		if err != nil {
			return nil, err
		}
		events, err := service.Events(request.Context(), filter)
		return EventsResponse{Events: events}, err
	}))
	mux.HandleFunc(policyPath, getOnly(func(request *http.Request) (any, error) {
		status, err := service.PolicyStatus(request.Context())
		return PolicyResponse{Policy: status}, err
	}))
	mux.HandleFunc(decisionsPath, getOnly(func(request *http.Request) (any, error) {
		filter, err := parseDecisionFilter(request)
		if err != nil {
			return nil, err
		}
		decisions, err := service.Decisions(request.Context(), filter)
		return DecisionsResponse{Decisions: decisions}, err
	}))
	mux.HandleFunc(doctorPath, getOnly(func(request *http.Request) (any, error) {
		diagnostics, err := service.Diagnostics(request.Context())
		return DiagnosticsResponse{Diagnostics: diagnostics}, err
	}))
	mux.HandleFunc(firewallPath+"/status", getOnly(func(request *http.Request) (any, error) {
		return FirewallStatusResponse{Firewall: service.FirewallStatus(request.Context())}, nil
	}))
	mux.HandleFunc(firewallPath+"/plan", getOnly(func(request *http.Request) (any, error) {
		return FirewallPlanResponse{Result: service.FirewallPlan(request.Context())}, nil
	}))
	return mux
}

func parseDecisionFilter(request *http.Request) (app.DecisionFilter, error) {
	query := request.URL.Query()
	filter := app.DecisionFilter{
		SourceID: query.Get("source"),
		ClientIP: query.Get("client_ip"),
		VHost:    query.Get("vhost"),
		Action:   query.Get("action"),
		Limit:    100,
	}
	if limit := query.Get("limit"); limit != "" {
		parsed, err := strconv.Atoi(limit)
		if err != nil || parsed < 1 || parsed > 500 {
			return app.DecisionFilter{}, &requestError{err: errors.New("decision limit must be between 1 and 500")}
		}
		filter.Limit = parsed
	}
	if filter.ClientIP != "" {
		if _, err := netip.ParseAddr(filter.ClientIP); err != nil {
			return app.DecisionFilter{}, &requestError{err: errors.New("client_ip must be a valid IP address")}
		}
	}
	if filter.VHost != "" && (len(filter.VHost) > 253 || strings.ContainsAny(filter.VHost, "\r\n\x00")) {
		return app.DecisionFilter{}, &requestError{err: errors.New("vhost is invalid")}
	}
	if filter.Action != "" && filter.Action != "allow" && filter.Action != "observe" && filter.Action != "recommend_block" {
		return app.DecisionFilter{}, &requestError{err: errors.New("action is invalid")}
	}
	return filter, nil
}

func parseEventFilter(request *http.Request) (app.EventFilter, error) {
	filter := app.EventFilter{SourceID: request.URL.Query().Get("source"), Limit: 100}
	if limit := request.URL.Query().Get("limit"); limit != "" {
		parsed, err := strconv.Atoi(limit)
		if err != nil || parsed < 1 || parsed > 500 {
			return app.EventFilter{}, &requestError{err: errors.New("event limit must be between 1 and 500")}
		}
		filter.Limit = parsed
	}
	return filter, nil
}

type requestError struct {
	err error
}

func (errorValue *requestError) Error() string {
	return errorValue.err.Error()
}

func (errorValue *requestError) Unwrap() error {
	return errorValue.err
}

func getOnly(operation func(*http.Request) (any, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
			return
		}
		response, err := operation(request)
		if err != nil {
			var invalidRequest *requestError
			if errors.As(err, &invalidRequest) {
				writeError(writer, http.StatusBadRequest, "invalid_request", "the request is not valid")
				return
			}
			writeError(writer, http.StatusServiceUnavailable, "service_unavailable", "the daemon cannot complete this request")
			return
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		return
	}
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, ErrorResponse{Code: code, Message: message})
}

func prepareSocketPath(socketPath string) error {
	if !filepath.IsAbs(socketPath) {
		return fmt.Errorf("control socket path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return fmt.Errorf("create control socket directory: %w", err)
	}
	return removeSocket(socketPath)
}

func removeSocket(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect control socket %q: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refuse to remove non-socket path %q", socketPath)
	}
	if err := os.Remove(socketPath); err != nil {
		return fmt.Errorf("remove control socket %q: %w", socketPath, err)
	}
	return nil
}
