package diagnostics

import (
  "log/slog"
  "net/http"
  "time"

  "github.com/gin-gonic/gin"
)

const reasonKey = "diagnosticReason"
const errorKindKey = "diagnosticErrorKind"

// Reason accepts only constant diagnostic codes defined in application code.
// Never pass a request value, error message, account or storage object here.
func Reason(c *gin.Context, code string) {
  c.Set(reasonKey, code)
}

func ReasonIfUnset(c *gin.Context, code string) {
  if c.GetString(reasonKey) == "" {
    Reason(c, code)
  }
}

func Failure(c *gin.Context, code string, err error) {
  Reason(c, code)
  if err != nil {
    c.Set(errorKindKey, errorKind(err))
  }
}

func Requests() gin.HandlerFunc {
  return requests(logger)
}

func requests(output *slog.Logger) gin.HandlerFunc {
  return func(c *gin.Context) {
    start := time.Now()
    id, err := requestID(c.Request.Header)
    if err != nil {
      Reason(c, "request_id_generation_failed")
      c.AbortWithStatus(http.StatusInternalServerError)
    } else {
      c.Header(requestIDHeader, id)
      c.Next()
    }
    status := c.Writer.Status()
    route := c.FullPath() // Registered route pattern, NOT the requested URL.
    if route == "" {
      route = "unmatched"
    }
    method := safeMethod(c.Request.Method)
    reason := c.GetString(reasonKey)
    severity := slog.LevelDebug
    switch {
    case status >= 500 || reason == "panic":
      severity = slog.LevelError
    case reason != "" || status >= 400:
      severity = slog.LevelWarn
    case (method == "POST" && route != "/vaults/:vaultName/secrets") || method == "PUT" || method == "DELETE" || method == "PATCH":
      severity = slog.LevelInfo
    }
    // The unauthenticated login page intentionally returns 401.
    if route == "/" && method == "GET" && status == http.StatusUnauthorized && reason == "" {
      severity = slog.LevelDebug
    }
    fields := []any{"request_id", id, "method", method, "route", route, "status", status, "duration_ms", time.Since(start).Milliseconds()}
    if reason != "" {
      fields = append(fields, "reason", reason)
    }
    if kind := c.GetString(errorKindKey); kind != "" {
      fields = append(fields, "error_kind", kind)
    }
    output.Log(c.Request.Context(), severity, "request", fields...)
  }
}

func safeMethod(method string) string {
  switch method {
  case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
    return method
  default:
    return "OTHER"
  }
}

// Recovery deliberately does not print the panic value, request dump or stack.
func Recovery() gin.HandlerFunc {
  return gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) {
    Reason(c, "panic")
    c.AbortWithStatus(http.StatusInternalServerError)
  })
}
