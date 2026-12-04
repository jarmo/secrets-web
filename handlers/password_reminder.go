package handlers

import (
  "net/http"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v5/middleware"
  "github.com/jarmo/secrets-web/v5/session"
  "github.com/jarmo/secrets-web/v5/templates"
)

func PasswordReminder(c *gin.Context) {
  current := c.MustGet("userSession").(session.UserSession)
  if !current.PasswordReminder {
    c.Redirect(http.StatusSeeOther, "/vaults")
    return
  }
  c.HTML(http.StatusOK, templates.Path("verify_password"), gin.H{
    "authPage": true,
    "pqUpgrade": !current.PrivateKey.Hybrid(),
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}
