package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/control"
)

func TestValidateListenerAddress(t *testing.T) {
	t.Parallel()

	for _, listen := range []string{
		"127.0.0.1:8080",
		"[::1]:8080",
		"localhost:8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"192.0.2.10:8080",
		"[2001:db8::10]:8080",
		"[fe80::1%lo]:8080",
	} {
		if err := validateListenerAddress(listen); err != nil {
			t.Errorf("validateListenerAddress(%q) returned an error: %v", listen, err)
		}
	}
	for _, listen := range []string{"example.test:8080", "localhost", "0.0.0.0"} {
		if err := validateListenerAddress(listen); err == nil {
			t.Errorf("validateListenerAddress(%q) unexpectedly succeeded", listen)
		}
	}
}

func TestNewServerCanBindAllIPv4Interfaces(t *testing.T) {
	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer("0.0.0.0:0", assetsDirectory, filepath.Join(t.TempDir(), "daemon.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()

	address, ok := server.listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsUnspecified() {
		t.Fatalf("listener address = %v, want unspecified IPv4 address", server.listener.Addr())
	}
}

func TestHandlerServesHealthAndSinglePageApplication(t *testing.T) {
	t.Parallel()

	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}
	handler := newHandler(assetsDirectory)

	healthRequest := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthResponse := httptest.NewRecorder()
	handler.ServeHTTP(healthResponse, healthRequest)
	if healthResponse.Code != http.StatusOK || !strings.Contains(healthResponse.Body.String(), `"state":"live"`) {
		t.Fatalf("health response = %d %q", healthResponse.Code, healthResponse.Body.String())
	}

	appRequest := httptest.NewRequest(http.MethodGet, "/system", nil)
	appResponse := httptest.NewRecorder()
	handler.ServeHTTP(appResponse, appRequest)
	if appResponse.Code != http.StatusOK || !strings.Contains(appResponse.Body.String(), "nginx-guard") {
		t.Fatalf("application response = %d %q", appResponse.Code, appResponse.Body.String())
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusNotFound {
		t.Fatalf("API response = %d, want %d", apiResponse.Code, http.StatusNotFound)
	}
}

func TestHandlerReadinessReportsDaemonUnavailableWithoutClaimingReady(t *testing.T) {
	t.Parallel()

	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := control.NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if err != nil {
		t.Fatal(err)
	}
	handler := newHandler(assetsDirectory, client)
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"reason_code":"daemon_unavailable"`) {
		t.Fatalf("readiness response = %d %s", response.Code, response.Body.String())
	}
}

func TestAuthenticatedHTTPBridgeForwardsOnlyAfterSessionValidation(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan *http.Request, 8)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		request.Body.Close()
		requestCopy := request.Clone(context.Background())
		requestCopy.Body = io.NopCloser(strings.NewReader(string(body)))
		requests <- requestCopy
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/auth/login":
			_ = json.NewEncoder(writer).Encode(control.LoginResponse{Token: "opaque-session", CSRFToken: "opaque-csrf", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Principal: control.PrincipalResponse{UserID: "operator", Username: "operator", Role: "operator", SessionID: "session-id"}})
		case "/v1/auth/session":
			if request.Header.Get(control.SessionHeader) != "opaque-session" {
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = writer.Write([]byte(`{"code":"unauthenticated","message":"authentication is required"}`))
				return
			}
			_ = json.NewEncoder(writer).Encode(control.SessionResponse{Principal: control.PrincipalResponse{UserID: "operator", Role: "operator", SessionID: "session-id"}})
		case "/v1/blocks":
			if request.Header.Get(control.SessionHeader) != "opaque-session" || request.Header.Get(control.CSRFHeader) != "opaque-csrf" {
				writer.WriteHeader(http.StatusForbidden)
				_, _ = writer.Write([]byte(`{"code":"csrf_invalid","message":"the request could not be validated"}`))
				return
			}
			writer.WriteHeader(http.StatusCreated)
			_, _ = writer.Write([]byte(`{"block":{"id":"block-1","target":"203.0.113.8/32","state":"active"}}`))
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	})}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		context, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(context)
		<-serveDone
	})
	client, err := control.NewClient(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := newHandler(assetsDirectory, client)

	login := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"operator","password":"correct-horse-battery"}`))
	login.Host = "ui.example.test"
	login.Header.Set("Origin", "http://ui.example.test")
	login.Header.Set("Content-Type", "application/json")
	loginResponse := httptest.NewRecorder()
	handler.ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusOK || strings.Contains(loginResponse.Body.String(), "opaque-session") || strings.Contains(loginResponse.Body.String(), "opaque-csrf") {
		t.Fatalf("login response = %d %q", loginResponse.Code, loginResponse.Body.String())
	}
	cookies := loginResponse.Result().Cookies()
	if len(cookies) != 2 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[1].HttpOnly || cookies[1].SameSite != http.SameSiteStrictMode {
		t.Fatalf("login cookies = %#v", cookies)
	}

	block := httptest.NewRequest(http.MethodPost, "/api/v1/blocks", strings.NewReader(`{"target":"203.0.113.8","duration_ms":60000,"reason":"incident"}`))
	block.Host = "ui.example.test"
	block.Header.Set("Origin", "http://ui.example.test")
	block.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		block.AddCookie(cookie)
	}
	blockResponse := httptest.NewRecorder()
	handler.ServeHTTP(blockResponse, block)
	if blockResponse.Code != http.StatusCreated {
		t.Fatalf("block response = %d %q", blockResponse.Code, blockResponse.Body.String())
	}
	first := <-requests
	second := <-requests
	third := <-requests
	if first.URL.Path != "/v1/auth/login" || second.URL.Path != "/v1/auth/session" || third.URL.Path != "/v1/blocks" {
		t.Fatalf("forwarded paths = %s, %s, %s", first.URL.Path, second.URL.Path, third.URL.Path)
	}
	if third.Header.Get(control.SessionHeader) != "opaque-session" || third.Header.Get(control.CSRFHeader) != "opaque-csrf" {
		t.Fatalf("block forwarding headers are incomplete")
	}
}

func TestWebAPIPathAllowsSettingsAndRestartRoutes(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"/api/v1/settings", "/api/v1/system/restart", "/api/v1/update/auto", "/api/v1/update/source", "/api/v1/firewall/provision", "/api/v1/ai/test"} {
		if _, ok := webAPIPath(path); !ok {
			t.Fatalf("webAPIPath(%q) = false, want true", path)
		}
	}
	for _, path := range []string{"/api/v1/system", "/api/v1/system/stop", "/api/v1/settings/extra"} {
		if _, ok := webAPIPath(path); ok {
			t.Fatalf("webAPIPath(%q) = true, want false", path)
		}
	}
}

func TestHTTPBridgeForwardsUpdateStatusAndStreamsBundle(t *testing.T) {
	t.Parallel()

	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan *http.Request, 8)
	bodies := make(chan string, 8)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		request.Body.Close()
		requestCopy := request.Clone(context.Background())
		requestCopy.Body = io.NopCloser(strings.NewReader(string(body)))
		requests <- requestCopy
		bodies <- string(body)
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/auth/session":
			if request.Header.Get(control.SessionHeader) != "opaque-session" {
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = writer.Write([]byte(`{"code":"unauthenticated","message":"authentication is required"}`))
				return
			}
			_ = json.NewEncoder(writer).Encode(control.SessionResponse{Principal: control.PrincipalResponse{UserID: "admin", Role: "admin", SessionID: "session-id"}})
		case "/v1/update":
			_ = json.NewEncoder(writer).Encode(control.UpdateStatusResponse{Update: app.UpdateStatus{Enabled: true, State: "staged", CurrentVersion: "v1.0.0", StagedVersion: "v1.1.0", Channel: "stable"}})
		case "/v1/update/download":
			if request.Header.Get(control.SessionHeader) != "opaque-session" || request.Header.Get(control.CSRFHeader) != "opaque-csrf" {
				writer.WriteHeader(http.StatusForbidden)
				_, _ = writer.Write([]byte(`{"code":"csrf_invalid","message":"the request could not be validated"}`))
				return
			}
			_ = json.NewEncoder(writer).Encode(control.UpdateDownloadResponse{Download: app.UpdateDownloadResult{State: "staged", Version: "v1.1.0"}})
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	})}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		context, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(context)
		<-serveDone
	})
	client, err := control.NewClient(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := newHandler(assetsDirectory, client)

	status := httptest.NewRequest(http.MethodGet, "/api/v1/update", nil)
	status.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "opaque-session"})
	statusResponse := httptest.NewRecorder()
	handler.ServeHTTP(statusResponse, status)
	if statusResponse.Code != http.StatusOK || !strings.Contains(statusResponse.Body.String(), `"staged_version":"v1.1.0"`) {
		t.Fatalf("update status response = %d %q", statusResponse.Code, statusResponse.Body.String())
	}

	bundle := "verified-bundle-bytes"
	download := httptest.NewRequest(http.MethodPost, "/api/v1/update/download", strings.NewReader(bundle))
	download.Host = "ui.example.test"
	download.Header.Set("Origin", "http://ui.example.test")
	download.Header.Set("Content-Type", "application/octet-stream")
	download.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "opaque-session"})
	download.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "opaque-csrf"})
	downloadResponse := httptest.NewRecorder()
	handler.ServeHTTP(downloadResponse, download)
	if downloadResponse.Code != http.StatusOK || !strings.Contains(downloadResponse.Body.String(), `"version":"v1.1.0"`) {
		t.Fatalf("update download response = %d %q", downloadResponse.Code, downloadResponse.Body.String())
	}

	first := <-requests
	firstBody := <-bodies
	second := <-requests
	secondBody := <-bodies
	third := <-requests
	thirdBody := <-bodies
	fourth := <-requests
	fourthBody := <-bodies
	if first.URL.Path != "/v1/auth/session" || second.URL.Path != "/v1/update" || third.URL.Path != "/v1/auth/session" || fourth.URL.Path != "/v1/update/download" {
		t.Fatalf("forwarded paths = %s, %s, %s, %s", first.URL.Path, second.URL.Path, third.URL.Path, fourth.URL.Path)
	}
	if firstBody != "" || secondBody != "" || thirdBody != "" {
		t.Fatalf("unexpected forwarded bodies = %q, %q, %q", firstBody, secondBody, thirdBody)
	}
	if fourthBody != bundle {
		t.Fatalf("forwarded bundle = %q, want %q", fourthBody, bundle)
	}
	if fourth.Header.Get(control.SessionHeader) != "opaque-session" || fourth.Header.Get(control.CSRFHeader) != "opaque-csrf" {
		t.Fatalf("download forwarding headers are incomplete")
	}
}

func TestHTTPBridgeRejectsUnauthenticatedInvalidOriginAndOversizedRequests(t *testing.T) {
	t.Parallel()

	assetsDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetsDirectory, "index.html"), []byte("<main>nginx-guard</main>"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := control.NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if err != nil {
		t.Fatal(err)
	}
	handler := newHandler(assetsDirectory, client)

	unauthenticated := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	unauthenticatedResponse := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedResponse, unauthenticated)
	if unauthenticatedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated response = %d", unauthenticatedResponse.Code)
	}

	invalidOrigin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"operator","password":"password"}`))
	invalidOrigin.Host = "ui.example.test"
	invalidOrigin.Header.Set("Origin", "http://attacker.example.test")
	invalidOrigin.Header.Set("Content-Type", "application/json")
	invalidOriginResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidOriginResponse, invalidOrigin)
	if invalidOriginResponse.Code != http.StatusForbidden {
		t.Fatalf("invalid origin response = %d", invalidOriginResponse.Code)
	}

	overflow := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"operator","password":"`+strings.Repeat("x", maxAPIRequestBody)+`"}`))
	overflow.Host = "ui.example.test"
	overflow.Header.Set("Origin", "http://ui.example.test")
	overflow.Header.Set("Content-Type", "application/json")
	overflowResponse := httptest.NewRecorder()
	handler.ServeHTTP(overflowResponse, overflow)
	if overflowResponse.Code != http.StatusBadRequest {
		t.Fatalf("overflow response = %d", overflowResponse.Code)
	}
}

func TestLoginLimiterBoundsAttemptsAndResetsAfterSuccess(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	limiter := &loginLimiter{now: func() time.Time { return now }, attempts: make(map[string]loginAttempt)}
	for attempt := 0; attempt < maxLoginAttempts; attempt++ {
		if !limiter.allow("127.0.0.1") {
			t.Fatalf("attempt %d was unexpectedly rejected", attempt)
		}
	}
	if limiter.allow("127.0.0.1") {
		t.Fatal("limiter accepted too many attempts")
	}
	limiter.success("127.0.0.1")
	if !limiter.allow("127.0.0.1") {
		t.Fatal("successful login did not reset peer limit")
	}
	now = now.Add(loginWindow)
	if !limiter.allow("127.0.0.2") {
		t.Fatal("window cleanup rejected a new peer")
	}
}
