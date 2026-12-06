package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateLoopbackListener(t *testing.T) {
	t.Parallel()

	for _, listen := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080"} {
		if err := validateLoopbackListener(listen); err != nil {
			t.Errorf("validateLoopbackListener(%q) returned an error: %v", listen, err)
		}
	}
	if err := validateLoopbackListener("0.0.0.0:8080"); err == nil {
		t.Fatal("validateLoopbackListener accepted a public listener")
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
	if healthResponse.Code != http.StatusOK || !strings.Contains(healthResponse.Body.String(), `"state":"ready"`) {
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
