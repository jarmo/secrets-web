package diagnostics

import (
  "bytes"
  "fmt"
  "log/slog"
  "os"
  "strings"
  "testing"
)

func TestSensitiveErrorsAreClassifiedNotPrinted(t *testing.T) {
  var output bytes.Buffer
  original := logger
  logger = slog.New(slog.NewTextHandler(&output, nil))
  t.Cleanup(func() { logger = original })
  secret := "private-data-never-log"
  err := &os.PathError{Op: secret, Path: secret, Err: os.ErrPermission}
  StartupFailure("storage_configuration", err)
  HTTPErrorLog().Println(secret)
  if _, err := (redactedWriter{"dependency_diagnostic"}).Write([]byte(secret)); err != nil {
    t.Fatal(err)
  }
  if strings.Contains(output.String(), secret) {
    t.Fatalf("Sensitive data leaked: %s", output.String())
  }
  for _, expected := range []string{"server_failed", "storage_configuration", "permission_denied", "http_transport_diagnostic", "dependency_diagnostic"} {
    if !strings.Contains(output.String(), expected) {
      t.Fatalf("Missing diagnostic %s: %s", expected, output.String())
    }
  }
  if errorKind(fmt.Errorf("%s", secret)) != "other" {
    t.Fatal("Unexpected error classification")
  }
}
