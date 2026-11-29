package handlers

import (
  "net/http"
  "net/url"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v3/internal/diagnostics"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
  "github.com/jarmo/secrets-web/v3/middleware"
  "github.com/jarmo/secrets-web/v3/session"
  "github.com/jarmo/secrets-web/v3/templates"
)

func VaultNavigation(source path.VaultSource) gin.HandlerFunc {
  return func(c *gin.Context) {
    current := c.MustGet("userSession").(session.UserSession)
    vaults, err := storage.AccessibleVaults(source, current.PrivateKey)
    if err != nil {
      diagnostics.Failure(c, "vault_discovery_failed", err)
      c.AbortWithStatus(http.StatusInternalServerError)
      return
    }
    accessible := make([]string, 0, len(vaults))
    for _, vault := range vaults {
      accessible = append(accessible, vault.Name)
    }
    c.Set("accessibleVaults", accessible)
    c.Next()
  }
}

func Vaults() gin.HandlerFunc {
  return func(c *gin.Context) {
    userSession := c.MustGet("userSession").(session.UserSession)
    accessible := c.GetStringSlice("accessibleVaults")
    if len(accessible) == 1 {
      c.Redirect(http.StatusSeeOther, "/vaults/"+url.PathEscape(accessible[0]))
      return
    }
    c.HTML(http.StatusOK, templates.Path("vaults"), gin.H{
      "username": userSession.Username,
      "vaults": accessible,
      "showVaultsLink": len(accessible) > 0,
      "csrfToken": middleware.CsrfToken(sessions.Default(c)),
    })
  }
}
