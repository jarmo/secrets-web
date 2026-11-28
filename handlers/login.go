package handlers

import (
  "net/http"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/user"
  "github.com/jarmo/secrets-web/middleware"
  "github.com/jarmo/secrets-web/session"
  "github.com/jarmo/secrets-web/templates"
)

func Login(usersDirectory string, active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
    if err := c.Request.ParseForm(); err != nil {
      showLoginError(c)
      return
    }
    usernames := c.Request.PostForm["username"]
    passwords := c.Request.PostForm["password"]
    if len(usernames) != 1 || len(passwords) != 1 || usernames[0] == "" || passwords[0] == "" || len(usernames[0]) > 64 || len(passwords[0]) > 1024 {
      showLoginError(c)
      return
    }

    account, err := user.Load(usersDirectory, usernames[0])
    if err != nil {
      showLoginError(c)
      return
    }
    privateKey, err := account.Unlock([]byte(passwords[0]))
    if err != nil {
      showLoginError(c)
      return
    }
    if err := active.Login(c, account, privateKey); err != nil {
      showLoginError(c)
      return
    }
    c.Status(http.StatusNoContent)
  }
}

func showLoginError(c *gin.Context) {
  c.HTML(http.StatusUnauthorized, templates.Path("login"), gin.H{
    "error": "Invalid username or password",
    "authPage": true,
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}
