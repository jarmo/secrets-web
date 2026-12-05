package handlers

import (
  "net/http"
  "time"

  "github.com/jarmo/secrets/crypto"
  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v6/internal/diagnostics"
  "github.com/jarmo/secrets/user"
  "github.com/jarmo/secrets-web/v6/middleware"
  "github.com/jarmo/secrets-web/v6/session"
  "github.com/jarmo/secrets-web/v6/templates"
)

func Login(usersDirectory string, active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
    if err := c.Request.ParseForm(); err != nil {
      diagnostics.Reason(c, "invalid_login_form")
      showLoginError(c, "")
      return
    }
    usernames := c.Request.PostForm["username"]
    passwords := c.Request.PostForm["password"]
    username := ""
    if len(usernames) == 1 && len(usernames[0]) <= 64 {
      username = usernames[0]
    }
    if username == "" || len(passwords) != 1 || passwords[0] == "" || len(passwords[0]) > 1024 {
      diagnostics.Reason(c, "invalid_login_fields")
      showLoginError(c, username)
      return
    }

    if !middleware.AcquireAuth(c) { return }
    account, err := user.Load(usersDirectory, username)
    if err != nil {
      crypto.DummyIdentityUnlock([]byte(passwords[0]))
      diagnostics.Failure(c, "password_authentication_failed", err)
      showLoginError(c, username)
      return
    }
    privateKey, err := account.Unlock([]byte(passwords[0]))
    if err != nil {
      diagnostics.Failure(c, "password_authentication_failed", err)
      showLoginError(c, username)
      return
    }
    if err := active.Login(c, account, privateKey); err != nil {
      diagnostics.Failure(c, "session_creation_failed", err)
      showLoginError(c, username)
      return
    }
    // Passkey storage is optional and must never prevent password recovery.
    if value, enabled := c.Get("passkeyStore"); enabled {
      store := value.(user.PasskeyStore)
      if records, err := store.Load(account); err != nil {
        diagnostics.Failure(c, "passkey_records_read_failed", err)
      } else if len(records.Keys) > 0 {
        if err := store.Update(account, func(records *user.PasskeyRecords) error {
          records.VerifyPassword(account, time.Now())
          return nil
        }); err != nil {
          diagnostics.Failure(c, "password_verification_record_failed", err)
        }
      }
    }
    c.Status(http.StatusNoContent)
  }
}

func showLoginError(c *gin.Context, username string) {
  _, passkeysEnabled := c.Get("passkeyStore")
  c.HTML(http.StatusUnauthorized, templates.Path("login"), gin.H{
    "error": "Invalid username or password",
    "loginUsername": username,
    "authPage": true,
    "passkeysEnabled": passkeysEnabled,
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}
