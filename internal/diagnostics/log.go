// Package diagnostics logs only explicitly selected, non-sensitive metadata.
package diagnostics

import (
  "context"
  "errors"
  "log"
  "log/slog"
  "os"
  "syscall"
)

var level slog.LevelVar
var logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: &level}))

// Configure is called once at startup. Dependency diagnostics may contain
// request data or file paths, so forward only their occurrence, not their text.
func Configure(debug bool) {
  if debug {
    level.Set(slog.LevelDebug)
  } else {
    level.Set(slog.LevelInfo)
  }
  slog.SetDefault(slog.New(slog.NewTextHandler(redactedWriter{"dependency_diagnostic"}, nil)))
}

type redactedWriter struct{ event string }

func (w redactedWriter) Write(p []byte) (int, error) {
  logger.Warn(w.event)
  return len(p), nil
}

func HTTPErrorLog() *log.Logger {
  return log.New(redactedWriter{"http_transport_diagnostic"}, "", 0)
}

func Starting(tls, passkeys bool) {
  logger.Info("server_starting", "tls", tls, "passkeys", passkeys)
}

func StartupFailure(stage string, err error) {
  logger.Error("server_failed", "stage", stage, "error_kind", errorKind(err))
}

// errorKind never serializes an error, which might contain user data.
func errorKind(err error) string {
  switch {
  case errors.Is(err, os.ErrPermission):
    return "permission_denied"
  case errors.Is(err, os.ErrNotExist):
    return "not_found"
  case errors.Is(err, os.ErrExist):
    return "already_exists"
  case errors.Is(err, syscall.ENOSPC):
    return "no_space"
  case errors.Is(err, syscall.EADDRINUSE):
    return "address_in_use"
  case errors.Is(err, context.DeadlineExceeded):
    return "timeout"
  case errors.Is(err, os.ErrInvalid):
    return "invalid"
  default:
    return "other"
  }
}
