package handlers

import (
  "crypto/ecdh"
  "net/http"
  "net/url"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
  "github.com/jarmo/secrets-web/middleware"
  "github.com/jarmo/secrets-web/session"
  "github.com/jarmo/secrets-web/templates"
)

func accessibleVaults(source path.VaultSource, privateKey *ecdh.PrivateKey) ([]string, error) {
  vaults, err := source.Vaults()
  if err != nil {
    return nil, err
  }
  accessible := make([]string, 0, len(vaults))
  for _, vault := range vaults {
    if err := storage.CanAccessForUser(vault.Path, privateKey); err == nil {
      accessible = append(accessible, vault.Name)
    }
  }
  return accessible, nil
}

func VaultNavigation(source path.VaultSource) gin.HandlerFunc {
  return func(c *gin.Context) {
    current := c.MustGet("userSession").(session.UserSession)
    accessible, err := accessibleVaults(source, current.PrivateKey)
    if err != nil {
      c.AbortWithStatus(http.StatusInternalServerError)
      return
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
      "showVaultsLink": len(accessible) > 1,
      "csrfToken": middleware.CsrfToken(sessions.Default(c)),
    })
  }
}
