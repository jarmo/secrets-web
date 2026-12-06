package handlers

import (
  "net/http"
  "net/url"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v6/internal/diagnostics"
  "github.com/jarmo/secrets/filter"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
  "github.com/jarmo/secrets-web/v6/middleware"
  "github.com/jarmo/secrets-web/v6/session"
  "github.com/jarmo/secrets-web/v6/templates"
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

// FilterVaults returns only matching accessible vault links, without redirecting
// when a filter leaves a single result.
func FilterVaults(c *gin.Context) {
  if err := c.Request.ParseForm(); err != nil {
    c.Status(http.StatusBadRequest)
    return
  }
  vaults := filter.List(c.GetStringSlice("accessibleVaults"), c.Request.PostForm.Get("filter"), func(name string, matches func(string) bool) bool {
    return matches(name)
  })
  c.HTML(http.StatusOK, templates.Path("_vaults"), gin.H{
    "vaults": vaults,
  })
}
