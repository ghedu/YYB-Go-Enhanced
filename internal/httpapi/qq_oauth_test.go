package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestQQStatusAndLoginEntry(t *testing.T) {
	t.Setenv("GIN_MODE", "test")

	disabled, err := NewApp(Config{ResourceRoot: t.TempDir(), AuthDriver: "sqlite"})
	if err != nil {
		t.Fatalf("NewApp() error = %v", err)
	}
	defer disabled.Close()
	handler := disabled.Handler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/qq-status", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("qq status = %d %s", rec.Code, rec.Body.String())
	}

	enabled, err := NewApp(Config{
		ResourceRoot:  t.TempDir(),
		AuthDriver:    "sqlite",
		QQAppID:       "101335729",
		QQAppKey:      "test-key",
		QQRedirectURI: "http://example.com/auth/qq/callback",
	})
	if err != nil {
		t.Fatalf("NewApp() enabled error = %v", err)
	}
	defer enabled.Close()
	handler = enabled.Handler()
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/qq-status", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("qq status enabled = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/qq", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("QQ login redirect status = %d body=%s", rec.Code, rec.Body.String())
	}
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, qqAuthorizeURL) || !strings.Contains(location, "client_id=101335729") || !strings.Contains(location, "state=") {
		t.Fatalf("QQ login location = %s", location)
	}
}

func TestSettingsPageInitializesQQBindingState(t *testing.T) {
	html, err := os.ReadFile("../../resource/templates/settings.html")
	if err != nil {
		t.Fatalf("read settings template: %v", err)
	}
	text := string(html)
	if !strings.Contains(text, "load().then(() => loadOAuth().catch(") {
		t.Fatal("settings page does not initialize QQ binding state on initial load")
	}
	if strings.Contains(text, "await load(); loadOAuth()") {
		t.Fatal("QQ binding state is still initialized from the session button handler")
	}
}
