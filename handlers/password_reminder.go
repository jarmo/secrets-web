package handlers

import (
  "net/http"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v3/middleware"
  "github.com/jarmo/secrets-web/v3/session"
  "github.com/jarmo/secrets-web/v3/templates"
)

func PasswordReminder(c *gin.Context) {
  current := c.MustGet("userSession").(session.UserSession)
  if !current.PasswordReminder {
    c.Redirect(http.StatusSeeOther, "/vaults")
    return
  }
  c.HTML(http.StatusOK, templates.Path("verify_password"), gin.H{
    "authPage": true,
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}
