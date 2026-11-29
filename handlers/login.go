package handlers

import (
  "net/http"
  "time"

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

    account, privateKey, err := user.Authenticate(usersDirectory, usernames[0], []byte(passwords[0]))
    if err != nil {
      showLoginError(c)
      return
    }
    if err := active.Login(c, account, privateKey); err != nil {
      showLoginError(c)
      return
    }
    // Passkey storage is optional and must never prevent password recovery.
    if value, enabled := c.Get("passkeyStore"); enabled {
      store := value.(user.PasskeyStore)
      if records, err := store.Load(account); err == nil && len(records.Keys) > 0 {
        _ = store.Update(account, func(records *user.PasskeyRecords) error {
          records.VerifyPassword(account, time.Now())
          return nil
        })
      }
    }
    c.Status(http.StatusNoContent)
  }
}

func showLoginError(c *gin.Context) {
  _, passkeysEnabled := c.Get("passkeyStore")
  c.HTML(http.StatusUnauthorized, templates.Path("login"), gin.H{
    "error": "Invalid username or password",
    "authPage": true,
    "passkeysEnabled": passkeysEnabled,
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}
