package assets

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedAssetsArePublicFilesOnly(t *testing.T) {
	server := http.FileServer(http.FS(Files))
	res := httptest.NewRecorder()
	server.ServeHTTP(res, httptest.NewRequest("GET", "/js/app.js", nil))
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "searchSecrets") {
		t.Fatal("Missing embedded app script", res.Code)
	}
	for _, path := range []string{"/embed.go", "/templates/views/login.tmpl"} {
		res = httptest.NewRecorder()
		server.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
		if res.Code != http.StatusNotFound {
			t.Fatal("Non-public file embedded", res.Code)
		}
	}
}
