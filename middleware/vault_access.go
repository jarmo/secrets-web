package middleware

import (
  "net/http"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v4/internal/diagnostics"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
  "github.com/jarmo/secrets-web/v4/session"
)

func VaultAccess(source path.VaultSource, usersDirectory string) gin.HandlerFunc {
  return func(c *gin.Context) {
    userSession := c.MustGet("userSession").(session.UserSession)
    vaultName := c.Param("vaultName")
    vaultPath, err := source.Get(vaultName)
    if err != nil {
      diagnostics.Failure(c, "vault_resolution_failed", err)
      c.AbortWithStatus(http.StatusNotFound)
      return
    }
    secrets, migrationErr, err := storage.ReadForUserWithMigration(vaultPath, usersDirectory, userSession.PrivateKey)
    if migrationErr != nil { diagnostics.Failure(c, "vault_pq_migration_failed", migrationErr) }
    if err != nil {
      diagnostics.Failure(c, "vault_read_failed", err)
      c.AbortWithStatus(http.StatusNotFound)
      return
    }
    c.Set("session", session.Vault{Name: vaultName, Path: vaultPath, UserKey: userSession.PrivateKey, Secrets: secrets})
    c.Next()
  }
}
