package router

import (
  "net/http"
  "net/http/httptest"
  "net/url"
  "os"
  "strings"
  "testing"

  "github.com/jarmo/secrets/user"
)

func TestUserPasswordChange(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  csrfCookie, csrfToken := fixture.csrf()
  oldPassword := fixture.userPassword
  newPassword := "different, secure user password 456"

  if result := fixture.send("GET", "/settings", "", csrfCookie, ""); result.Code != http.StatusSeeOther {
    t.Fatalf("Settings accessible without login: %d", result.Code)
  }
  userCookie, sessionCSRF := fixture.loginWithCSRF(csrfCookie, csrfToken)
  settings := fixture.send("GET", "/settings", "", userCookie, "")
  if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), "Change password") {
    t.Fatalf("Settings unavailable: %d", settings.Code)
  }

  beforeProduction, err := os.ReadFile(fixture.productionPath)
  if err != nil {
    t.Fatal(err)
  }
  beforeDevelopment, err := os.ReadFile(fixture.developmentPath)
  if err != nil {
    t.Fatal(err)
  }

  change := func(current, next, confirmation string, csrf string) *httptest.ResponseRecorder {
    t.Helper()
    form := url.Values{
      "currentPassword": {current},
      "newPassword": {next},
      "confirmation": {confirmation},
    }
    return fixture.send("POST", "/settings/password", form.Encode(), userCookie, csrf)
  }

  if result := change(oldPassword, newPassword, newPassword, ""); result.Code != http.StatusPreconditionFailed {
    t.Fatalf("Change without CSRF allowed: %d", result.Code)
  }
  if result := change("incorrect password", newPassword, newPassword, sessionCSRF); result.Code != http.StatusBadRequest || result.Body.String() != "Unable to change password. Check the current password." {
    t.Fatalf("Wrong current password accepted: %d", result.Code)
  }
  if result := change(oldPassword, newPassword, "doesn't match", sessionCSRF); result.Code != http.StatusBadRequest || result.Body.String() != user.ErrPasswordMismatch.Error() {
    t.Fatalf("Mismatched confirmation accepted: %d", result.Code)
  }
  if result := change(oldPassword, "too short", "too short", sessionCSRF); result.Code != http.StatusBadRequest || result.Body.String() != user.ErrInvalidPasswordLength.Error() {
    t.Fatalf("Short new password accepted: %d", result.Code)
  }
  if result := change(oldPassword, oldPassword, oldPassword, sessionCSRF); result.Code != http.StatusBadRequest || result.Body.String() != user.ErrPasswordUnchanged.Error() {
    t.Fatalf("Unchanged password accepted: %d", result.Code)
  }
  if result := fixture.send("GET", "/vaults", "", userCookie, ""); result.Code != http.StatusOK {
    t.Fatalf("Failed password change invalidated session: %d", result.Code)
  }

  if result := change(oldPassword, newPassword, newPassword, sessionCSRF); result.Code != http.StatusNoContent {
    t.Fatalf("Password change: %d", result.Code)
  }
  if result := fixture.send("GET", "/vaults", "", userCookie, ""); result.Code != http.StatusSeeOther {
    t.Fatalf("Session remained active after password change: %d", result.Code)
  }
  if result := fixture.send("GET", "/settings", "", userCookie, ""); result.Code != http.StatusSeeOther {
    t.Fatalf("Settings remained accessible after password change: %d", result.Code)
  }

  oldCredentials := url.Values{"username": {"bob"}, "password": {oldPassword}}.Encode()
  if result := fixture.send("POST", "/login", oldCredentials, csrfCookie, csrfToken); result.Code != http.StatusUnauthorized {
    t.Fatalf("Old password still works: %d", result.Code)
  }
  newCredentials := url.Values{"username": {"bob"}, "password": {newPassword}}.Encode()
  login := fixture.send("POST", "/login", newCredentials, csrfCookie, csrfToken)
  if login.Code != http.StatusNoContent {
    t.Fatalf("New password rejected: %d", login.Code)
  }
  newCookie := login.Header().Get("Set-Cookie")
  vaults := fixture.send("GET", "/vaults", "", newCookie, "")
  if vaults.Code != http.StatusOK || !strings.Contains(vaults.Body.String(), "production") || !strings.Contains(vaults.Body.String(), "development") {
    t.Fatalf("Previously accessible vaults are unavailable: %d", vaults.Code)
  }
  for _, vaultName := range []string{"production", "development"} {
    if result := fixture.send("GET", "/vaults/"+vaultName, "", newCookie, ""); result.Code != http.StatusOK {
      t.Fatalf("Lost access to %s: %d", vaultName, result.Code)
    }
  }

  afterProduction, err := os.ReadFile(fixture.productionPath)
  if err != nil {
    t.Fatal(err)
  }
  afterDevelopment, err := os.ReadFile(fixture.developmentPath)
  if err != nil {
    t.Fatal(err)
  }
  if string(afterProduction) != string(beforeProduction) || string(afterDevelopment) != string(beforeDevelopment) {
    t.Fatal("Changing the account password rewrote a vault")
  }
}

func TestUserPasswordChangeRequiresUserSession(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  csrfCookie, csrfToken := fixture.csrf()
  form := url.Values{
    "currentPassword": {fixture.userPassword},
    "newPassword": {"some other long password 123"},
    "confirmation": {"some other long password 123"},
  }
  result := fixture.send("POST", "/settings/password", form.Encode(), csrfCookie, csrfToken)
  if result.Code != http.StatusSeeOther {
    t.Fatalf("Unauthenticated password change returned %d", result.Code)
  }
}
