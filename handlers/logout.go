package handlers

import (
  "net/http"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v3/internal/diagnostics"
  "github.com/jarmo/secrets-web/v3/session"
)

func Logout(active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    if err := active.Logout(c); err != nil {
      diagnostics.Failure(c, "session_logout_failed", err)
      c.Status(http.StatusUnauthorized)
      return
    }
    c.Status(http.StatusNoContent)
  }
}
