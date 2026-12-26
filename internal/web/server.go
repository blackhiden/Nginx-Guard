// Package web serves unprivileged WebUI static assets.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/control"
	"github.com/nginx-guard/nginx-guard/internal/metrics"
)

const (
	sessionCookieName = "nginx_guard_session"
	csrfCookieName    = "nginx_guard_csrf"
	maxAPIRequestBody = 16 << 10
	loginWindow       = 5 * time.Minute
	maxLoginAttempts  = 5
	maxLoginPeers     = 1024
)

type loginAttempt struct {
	startedAt time.Time
	count     int
}

type loginLimiter struct {
	mu       sync.Mutex
	now      func() time.Time
	attempts map[string]loginAttempt
}

// Server serves static WebUI assets and the authenticated HTTP API.
type Server struct {
	listener   net.Listener
	httpServer *http.Server
}

// NewServer creates a WebUI server bound to an IP address or localhost.
func NewServer(listen, assetsDirectory, daemonSocket string) (*Server, error) {
	if err := validateListenerAddress(listen); err != nil {
		return nil, err
	}
	info, err := os.Stat(assetsDirectory)
	if err != nil {
		return nil, fmt.Errorf("inspect WebUI assets: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("WebUI assets path must be a directory")
	}
	client, err := control.NewClient(daemonSocket)
	if err != nil {
		return nil, fmt.Errorf("create daemon control client: %w", err)
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen for WebUI: %w", err)
	}

	return &Server{
		listener: listener,
		httpServer: &http.Server{
			Handler:           newHandler(assetsDirectory, client),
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

func newHandler(assetsDirectory string, clients ...*control.Client) http.Handler {
	var client *control.Client
	if len(clients) > 0 {
		client = clients[0]
	}
	var bridge http.Handler
	if client != nil {
		bridge = apiHandler(client)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, request *http.Request) {
		writeJSONHealth(writer, http.StatusOK, map[string]string{"state": "live"})
	})
	mux.HandleFunc("GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
		if client == nil {
			writeJSONHealth(writer, http.StatusServiceUnavailable, map[string]string{"state": "daemon_unavailable", "reason_code": "daemon_client_unavailable"})
			return
		}
		readiness, err := client.Readiness(request.Context())
		if err != nil {
			writeJSONHealth(writer, http.StatusServiceUnavailable, map[string]string{"state": "daemon_unavailable", "reason_code": "daemon_unavailable"})
			return
		}
		status := http.StatusOK
		if !readiness.Readiness.Ready {
			status = http.StatusServiceUnavailable
		}
		writeJSONHealth(writer, status, readiness.Readiness)
	})
	mux.HandleFunc("GET /metrics", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		state := "unavailable"
		if client != nil {
			if readiness, err := client.Readiness(request.Context()); err == nil && readiness.Readiness.Ready {
				state = "ready"
			}
		}
		_ = metrics.RenderWeb(writer, state)
	})
	mux.Handle("GET /", spaHandler(assetsDirectory))
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api" || strings.HasPrefix(request.URL.Path, "/api/") {
			if client == nil {
				http.NotFound(writer, request)
				return
			}
			bridge.ServeHTTP(writer, request)
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func writeJSONHealth(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func apiHandler(client *control.Client) http.Handler {
	limiter := &loginLimiter{now: time.Now, attempts: make(map[string]loginAttempt)}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path, ok := webAPIPath(request.URL.Path)
		if !ok {
			writeAPIError(writer, http.StatusNotFound, "not_found", "the requested API route was not found")
			return
		}
		if request.Method != http.MethodGet && request.Method != http.MethodPost && request.Method != http.MethodDelete {
			writeAPIError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "the request method is not supported")
			return
		}
		if request.Method != http.MethodGet {
			if !sameOrigin(request) {
				writeAPIError(writer, http.StatusForbidden, "origin_invalid", "the request origin is not allowed")
				return
			}
			mediaType := request.Header.Get("Content-Type")
			if path == "/v1/update/download" {
				if !strings.HasPrefix(mediaType, "application/octet-stream") {
					writeAPIError(writer, http.StatusUnsupportedMediaType, "invalid_request", "the request content type is not supported")
					return
				}
			} else if !strings.HasPrefix(mediaType, "application/json") {
				writeAPIError(writer, http.StatusUnsupportedMediaType, "invalid_request", "the request content type is not supported")
				return
			}
		}
		loginPeer := ""
		if path == "/v1/auth/login" {
			loginPeer = directPeerAddress(request.RemoteAddr)
			if !limiter.allow(loginPeer) {
				writeAPIError(writer, http.StatusTooManyRequests, "rate_limited", "too many login attempts; wait before trying again")
				return
			}
		}
		if path != "/v1/auth/login" {
			if response, err := validateBrowserSession(request, client); err != nil {
				writeAPIError(writer, http.StatusServiceUnavailable, "daemon_unavailable", "the daemon is not available")
				return
			} else if response.Status != http.StatusOK {
				writer.Header().Set("Content-Type", "application/json")
				writer.Header().Set("Cache-Control", "no-store")
				writer.WriteHeader(response.Status)
				_, _ = writer.Write(response.Body)
				return
			}
		}
		if path == "/v1/update/download" {
			session, _ := request.Cookie(sessionCookieName)
			csrf, _ := request.Cookie(csrfCookieName)
			sessionToken := ""
			csrfToken := ""
			if session != nil {
				sessionToken = session.Value
			}
			if csrf != nil {
				csrfToken = csrf.Value
			}
			forwarded, err := client.ForwardStream(request.Context(), control.ForwardRequest{
				Method:    request.Method,
				Path:      path,
				Session:   sessionToken,
				CSRF:      csrfToken,
				UserAgent: request.UserAgent(),
				RequestID: uuid.NewString(),
			}, request.Body)
			if err != nil {
				writeAPIError(writer, http.StatusServiceUnavailable, "daemon_unavailable", "the daemon is not available")
				return
			}
			writer.Header().Set("Content-Type", "application/json")
			writer.Header().Set("Cache-Control", "no-store")
			writer.WriteHeader(forwarded.Status)
			_, _ = writer.Write(forwarded.Body)
			return
		}
		body, err := readRequestBody(request)
		if err != nil {
			writeAPIError(writer, http.StatusBadRequest, "invalid_request", "the request is not valid")
			return
		}
		session, _ := request.Cookie(sessionCookieName)
		csrf, _ := request.Cookie(csrfCookieName)
		sessionToken := ""
		csrfToken := ""
		if session != nil {
			sessionToken = session.Value
		}
		if csrf != nil {
			csrfToken = csrf.Value
		}
		forwarded, err := client.Forward(request.Context(), control.ForwardRequest{
			Method:    request.Method,
			Path:      path + querySuffix(request.URL.RawQuery),
			Body:      body,
			Session:   sessionToken,
			CSRF:      csrfToken,
			UserAgent: request.UserAgent(),
			RequestID: uuid.NewString(),
		})
		if err != nil {
			writeAPIError(writer, http.StatusServiceUnavailable, "daemon_unavailable", "the daemon is not available")
			return
		}
		if path == "/v1/auth/login" && forwarded.Status == http.StatusOK {
			var login control.LoginResponse
			if err := json.Unmarshal(forwarded.Body, &login); err != nil {
				writeAPIError(writer, http.StatusBadGateway, "daemon_response_invalid", "the daemon returned an invalid response")
				return
			}
			setSessionCookies(writer, request, login)
			forwarded.Body = loginResponseForBrowser(login)
			limiter.success(loginPeer)
		}
		if path == "/v1/auth/logout" && forwarded.Status >= http.StatusOK && forwarded.Status < http.StatusMultipleChoices {
			clearSessionCookies(writer, request)
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(forwarded.Status)
		_, _ = writer.Write(forwarded.Body)
	})
}

func (limiter *loginLimiter) allow(peer string) bool {
	now := limiter.now().UTC()
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	for key, attempt := range limiter.attempts {
		if now.Sub(attempt.startedAt) >= loginWindow {
			delete(limiter.attempts, key)
		}
	}
	attempt := limiter.attempts[peer]
	if attempt.startedAt.IsZero() {
		if len(limiter.attempts) >= maxLoginPeers {
			return false
		}
		attempt.startedAt = now
	}
	if attempt.count >= maxLoginAttempts {
		return false
	}
	attempt.count++
	limiter.attempts[peer] = attempt
	return true
}

func (limiter *loginLimiter) success(peer string) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	delete(limiter.attempts, peer)
}

func directPeerAddress(remoteAddress string) string {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err == nil && host != "" {
		return host
	}
	if len(remoteAddress) > 128 {
		return remoteAddress[:128]
	}
	return remoteAddress
}

func validateBrowserSession(request *http.Request, client *control.Client) (control.ForwardResponse, error) {
	session, err := request.Cookie(sessionCookieName)
	if err != nil || session.Value == "" {
		return control.ForwardResponse{Status: http.StatusUnauthorized, Body: json.RawMessage(`{"code":"unauthenticated","message":"authentication is required"}`)}, nil
	}
	return client.Forward(request.Context(), control.ForwardRequest{Method: http.MethodGet, Path: "/v1/auth/session", Session: session.Value, UserAgent: request.UserAgent(), RequestID: uuid.NewString()})
}

func webAPIPath(path string) (string, bool) {
	if !strings.HasPrefix(path, "/api") {
		return "", false
	}
	path = strings.TrimPrefix(path, "/api")
	switch path {
	case "/v1/status", "/v1/sources", "/v1/events", "/v1/policy", "/v1/policy/mode", "/v1/decisions", "/v1/diagnostics", "/v1/audit", "/v1/automatic", "/v1/firewall/reconcile", "/v1/automatic/rollback", "/v1/firewall/status", "/v1/firewall/plan", "/v1/firewall/provision", "/v1/blocks", "/v1/allows", "/v1/users", "/v1/auth/login", "/v1/auth/session", "/v1/auth/logout", "/v1/firewall/authorize", "/v1/update", "/v1/update/check", "/v1/update/download", "/v1/update/apply", "/v1/update/rollback", "/v1/update/auto", "/v1/update/source", "/v1/settings", "/v1/system/restart", "/v1/ai/test":
		return path, true
	default:
		return "", false
	}
}

func readRequestBody(request *http.Request) (json.RawMessage, error) {
	if request.Method == http.MethodGet {
		return nil, nil
	}
	contents, err := io.ReadAll(io.LimitReader(request.Body, maxAPIRequestBody+1))
	if err != nil || len(contents) > maxAPIRequestBody {
		return nil, errors.New("body exceeds limit")
	}
	if !json.Valid(contents) {
		return nil, errors.New("body is not JSON")
	}
	return json.RawMessage(contents), nil
}

func sameOrigin(request *http.Request) bool {
	origin := request.Header.Get("Origin")
	if origin == "" {
		return false
	}
	return origin == "http://"+request.Host || origin == "https://"+request.Host
}

func setSessionCookies(writer http.ResponseWriter, request *http.Request, login control.LoginResponse) {
	expiresAt, err := time.Parse(time.RFC3339, login.ExpiresAt)
	if err != nil {
		expiresAt = time.Now().Add(time.Hour)
	}
	secure := request.TLS != nil
	http.SetCookie(writer, &http.Cookie{Name: sessionCookieName, Value: login.Token, Path: "/", Expires: expiresAt, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure})
	http.SetCookie(writer, &http.Cookie{Name: csrfCookieName, Value: login.CSRFToken, Path: "/", Expires: expiresAt, HttpOnly: false, SameSite: http.SameSiteStrictMode, Secure: secure})
}

func clearSessionCookies(writer http.ResponseWriter, request *http.Request) {
	secure := request.TLS != nil
	for _, name := range []string{sessionCookieName, csrfCookieName} {
		http.SetCookie(writer, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: name == sessionCookieName, SameSite: http.SameSiteStrictMode, Secure: secure})
	}
}

func loginResponseForBrowser(login control.LoginResponse) []byte {
	response, _ := json.Marshal(struct {
		Principal control.PrincipalResponse `json:"principal"`
		ExpiresAt string                    `json:"expires_at"`
	}{Principal: login.Principal, ExpiresAt: login.ExpiresAt})
	return response
}

func querySuffix(query string) string {
	if query == "" {
		return ""
	}
	return "?" + query
}

func writeAPIError(writer http.ResponseWriter, status int, code, message string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(`{"code":"` + code + `","message":"` + message + `"}`))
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

func validateListenerAddress(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("parse WebUI listen address: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	return errors.New("WebUI listener must use an IP address or localhost")
}
