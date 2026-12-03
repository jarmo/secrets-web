package middleware

import (
  "net/http"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v4/internal/diagnostics"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
  "github.com/jarmo/secrets-web/v4/session"
)

func VaultAccess(source path.VaultSource) gin.HandlerFunc {
  return func(c *gin.Context) {
    userSession := c.MustGet("userSession").(session.UserSession)
    vaultName := c.Param("vaultName")
    vaultPath, err := source.Get(vaultName)
    if err != nil {
      diagnostics.Failure(c, "vault_resolution_failed", err)
      c.AbortWithStatus(http.StatusNotFound)
      return
    }
    secrets, err := storage.ReadForUser(vaultPath, userSession.PrivateKey)
    if err != nil {
      diagnostics.Failure(c, "vault_read_failed", err)
      c.AbortWithStatus(http.StatusNotFound)
      return
    }
    c.Set("session", session.Vault{Name: vaultName, Path: vaultPath, UserKey: userSession.PrivateKey, Secrets: secrets})
    c.Next()
  }
}
