package diagnostics

import (
  "bytes"
  "errors"
  "log/slog"
  "net/http"
  "net/http/httptest"
  "strings"
  "testing"

  "github.com/gin-gonic/gin"
)

func TestRequestDiagnosticsDoNotLeakRequestData(t *testing.T) {
  var output bytes.Buffer
  log := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
  router := gin.New()
  router.Use(requests(log), Recovery())
  router.PUT("/vaults/:vaultName/:id", func(c *gin.Context) {
    _ = c.Error(errors.New("private-error-message"))
    Failure(c, "vault_mutation_failed", errors.New("private-storage-error"))
    c.Status(http.StatusInternalServerError)
  })
  router.POST("/login", func(c *gin.Context) { panic("private-panic-value") })
  router.POST("/vaults/:vaultName/secrets", func(c *gin.Context) { c.Status(200) })
  for _, tc := range []struct {
    method, path string
    status       int
  }{
    {"PUT", "/vaults/private-vault/private-id?filter=private-search", 500},
    {"POST", "/login", 500},
    {"POST", "/vaults/private-vault/secrets", 200},
    {"PRIVATE-METHOD", "/private-unmatched", 404},
  } {
    req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("private-body"))
    req.Header.Set(requestIDHeader, "private-request-id")
    req.Header.Set("Cookie", "private-cookie")
    req.Header.Set("X-Tab-Token", "private-tab-token")
    req.Header.Set("X-Csrf-Token", "private-csrf-token")
    req.Header.Set("Authorization", "private-authorization")
    req.Header.Set("User-Agent", "private-agent")
    res := httptest.NewRecorder()
    router.ServeHTTP(res, req)
    if id := res.Header().Get(requestIDHeader); len(id) != 32 || !strings.Contains(output.String(), "request_id="+id) {
      t.Fatalf("Expected generated response ID in log, got %q", id)
    }
    if res.Code != tc.status {
      t.Fatalf("Expected %d, got %d", tc.status, res.Code)
    }
  }
  if strings.Contains(strings.ToLower(output.String()), "private-") {
    t.Fatalf("Request data leaked: %s", output.String())
  }
  for _, expected := range []string{"route=/vaults/:vaultName/:id", "status=500", "reason=vault_mutation_failed", "reason=panic", "route=/vaults/:vaultName/secrets", "method=OTHER", "route=unmatched", "duration_ms="} {
    if !strings.Contains(output.String(), expected) {
      t.Fatalf("Missing %q in %s", expected, output.String())
    }
  }
}

func TestRequestLoggingLevels(t *testing.T) {
  var output bytes.Buffer
  router := gin.New()
  router.Use(requests(slog.New(slog.NewTextHandler(&output, nil))), Recovery())
  router.GET("/", func(c *gin.Context) { c.Status(401) })
  router.GET("/session/status", func(c *gin.Context) { c.Status(204) })
  router.POST("/login", func(c *gin.Context) { c.Status(204) })
  router.POST("/vaults/:vaultName/secrets", func(c *gin.Context) { c.Status(200) })
  router.DELETE("/vaults/:vaultName/:id", func(c *gin.Context) {
    Reason(c, "secret_not_found")
    c.Status(200)
  })
  for _, tc := range []struct{ method, path string }{{"GET", "/"}, {"GET", "/session/status"}, {"POST", "/login"}, {"POST", "/vaults/a/secrets"}, {"DELETE", "/vaults/a/b"}} {
    router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.path, nil))
  }
  logs := output.String()
  if strings.Contains(logs, "method=GET") || strings.Contains(logs, "route=/vaults/:vaultName/secrets") || !strings.Contains(logs, "level=INFO") || !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "reason=secret_not_found") {
    t.Fatalf("Unexpected log levels: %s", logs)
  }
}

func TestRequestIDCorrelatesLogsAndResponses(t *testing.T) {
  var output bytes.Buffer
  router := gin.New()
  router.Use(requests(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))), Recovery())
  router.GET("/read", func(c *gin.Context) { c.Status(200) })
  router.POST("/write", func(c *gin.Context) { c.Status(204) })
  router.POST("/rejected", func(c *gin.Context) { c.AbortWithStatus(400) })
  router.POST("/panic", func(c *gin.Context) { panic("private-panic-value") })
  id := "7a42d31e8bc04f6aa29137da02e15c89"
  for _, tc := range []struct{ method, path, level string }{
    {"GET", "/read", "DEBUG"},
    {"POST", "/write", "INFO"},
    {"POST", "/rejected", "WARN"},
    {"POST", "/panic", "ERROR"},
    {"GET", "/unmatched", "WARN"},
  } {
    output.Reset()
    req := httptest.NewRequest(tc.method, tc.path, nil)
    req.Header.Set(requestIDHeader, id)
    res := httptest.NewRecorder()
    router.ServeHTTP(res, req)
    if actual := res.Header().Get(requestIDHeader); actual != id {
      t.Fatalf("Expected response ID %q, got %q", id, actual)
    }
    if logs := output.String(); !strings.Contains(logs, "request_id="+id) || !strings.Contains(logs, "level="+tc.level) {
      t.Fatalf("Expected correlated %s log, got %s", tc.level, logs)
    }
  }
  output.Reset()
  res := httptest.NewRecorder()
  router.ServeHTTP(res, httptest.NewRequest("GET", "/read", nil))
  generated := res.Header().Get(requestIDHeader)
  if len(generated) != 32 || generated == id || !strings.Contains(output.String(), "request_id="+generated) {
    t.Fatalf("Expected generated response ID in log, got %q", generated)
  }
}
