package handlers

import (
  "net/http"
  "sort"

  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v5/internal/diagnostics"
  "github.com/jarmo/secrets/user"
  "github.com/jarmo/secrets-web/v5/middleware"
  "github.com/jarmo/secrets-web/v5/session"
  "github.com/jarmo/secrets-web/v5/templates"
)

func Settings(c *gin.Context) {
  userSession := c.MustGet("userSession").(session.UserSession)
  var keys []user.Passkey
  var displayError string
  const passkeyRecordsError = "Unable to read passkey records. Password authentication remains available."
  value, passkeysEnabled := c.Get("passkeyStore")
  if passkeysEnabled {
    store := value.(user.PasskeyStore)
    account, err := user.Load(store.Directory, userSession.Username)
    if err != nil {
      diagnostics.Failure(c, "account_read_failed", err)
      displayError = passkeyRecordsError
    } else if records, err := store.Load(account); err != nil {
      diagnostics.Failure(c, "passkey_records_read_failed", err)
      displayError = passkeyRecordsError
    } else {
      keys = records.Keys
      sort.SliceStable(keys, func(i, j int) bool {
        return keys[i].CreatedAt.After(keys[j].CreatedAt)
      })
    }
  }
  c.HTML(http.StatusOK, templates.Path("settings"), gin.H{
    "passkeysEnabled": passkeysEnabled,
    "error": displayError,
    "passkeys": keys,
    "username": userSession.Username,
    "showVaultsLink": len(c.GetStringSlice("accessibleVaults")) > 0,
    "csrfToken": middleware.CsrfToken(sessions.Default(c)),
  })
}

func ChangeUserPassword(usersDirectory string, active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
    if err := c.Request.ParseForm(); err != nil {
      diagnostics.Reason(c, "invalid_password_change_form")
      c.String(http.StatusBadRequest, "Invalid request")
      return
    }

    currentPassword := c.PostForm("currentPassword")
    newPassword := c.PostForm("newPassword")
    confirmation := c.PostForm("confirmation")
    if currentPassword == "" {
      diagnostics.Reason(c, "missing_current_password")
      c.String(http.StatusBadRequest, "Current password is required")
      return
    }
    if err := user.ValidatePasswordChange([]byte(currentPassword), []byte(newPassword), []byte(confirmation)); err != nil {
      diagnostics.Reason(c, "password_validation_failed")
      c.String(http.StatusBadRequest, err.Error())
      return
    }

    if !middleware.AcquireAuth(c) { return }
    userSession := c.MustGet("userSession").(session.UserSession)
    if err := user.ChangePassword(usersDirectory, userSession.Username, []byte(currentPassword), []byte(newPassword)); err != nil {
      diagnostics.Failure(c, "password_change_failed", err)
      c.String(http.StatusBadRequest, "Unable to change password. Check the current password.")
      return
    }
    if err := active.Logout(c); err != nil {
      diagnostics.Failure(c, "session_logout_failed", err)
      c.Status(http.StatusInternalServerError)
      return
    }
    c.Status(http.StatusNoContent)
  }
}
