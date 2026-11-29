package handlers

import (
  "errors"
  "net/http"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v3/internal/diagnostics"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/vault"
  "github.com/jarmo/secrets-web/v3/session"
  "github.com/jarmo/secrets-web/v3/redirect"
)

func finishMutation(c *gin.Context, sessionVault session.Vault, err error, message string) {
  if errors.Is(err, vault.ErrSecretNotFound) {
    diagnostics.Reason(c, "secret_not_found")
    // The request's initial snapshot may be stale. Recheck access and show
    // the current contents rather than resurrecting an already deleted secret.
    secrets, readErr := storage.ReadForUser(sessionVault.Path, sessionVault.UserKey)
    if readErr != nil {
      diagnostics.Failure(c, "vault_read_failed", readErr)
      c.Status(http.StatusNotFound)
      return
    }
    sessionVault.Secrets = secrets
    c.Set("session", sessionVault)
    renderVault(c, err)
    return
  }
  if err != nil {
    diagnostics.Failure(c, "vault_mutation_failed", err)
    c.Status(http.StatusInternalServerError)
    return
  }
  redirect.WithMessage(c, sessionVault.URL(), message)
}
