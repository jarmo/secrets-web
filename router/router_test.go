package router

import (
  "encoding/base64"
  "net/http"
  "net/http/httptest"
  "strings"
  "testing"

  "github.com/jarmo/secrets/secret"
  "github.com/jarmo/secrets/storage"
)

func TestRouterUserVaultCRUD(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  csrfCookie, csrf := fixture.csrf()
  cookie, csrf := fixture.loginWithCSRF(csrfCookie, csrf)
  key, err := fixture.bob.Unlock([]byte(fixture.userPassword))
  if err != nil {
    t.Fatal(err)
  }
  first, second := secret.New("first", "first-unique-value"), secret.New("second", "second-unique-value")
  if err := storage.WriteForUser(fixture.productionPath, key, []secret.Secret{first, second}); err != nil {
    t.Fatal(err)
  }
  const path = "/vaults/production"
  for _, filter := range []string{"second", "missing"} {
    res := fixture.send("GET", path+"/secrets?filter="+filter, "", cookie, "")
    if res.Code != http.StatusOK || strings.Contains(res.Body.String(), "first-unique-value") || (strings.Contains(res.Body.String(), "second-unique-value") != (filter == "second")) {
      t.Fatalf("Filter %s: %d %s", filter, res.Code, res.Body.String())
    }
  }
  for _, token := range []string{"", "invalid"} {
    if res := fixture.send("POST", path, "name=new&value=value", cookie, token); res.Code != http.StatusPreconditionFailed {
      t.Fatalf("Invalid CSRF: %d", res.Code)
    }
  }
  for _, method := range []string{"PUT", "DELETE"} {
    if res := fixture.send(method, path+"/not-a-uuid", "name=new&value=value", cookie, csrf); res.Code != http.StatusBadRequest { t.Fatalf("Invalid UUID: %d", res.Code) }
  }
  const unknown = "/00000000-0000-0000-0000-000000000000"
  for _, method := range []string{"PUT", "DELETE"} {
    res := fixture.send(method, path+unknown, "name=new&value=value", cookie, csrf)
    if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Secret by specified id not found!") {
      t.Fatalf("Unknown secret: %d %s", res.Code, res.Body.String())
    }
  }
  entries, err := storage.ReadForUser(fixture.productionPath, key)
  if err != nil || len(entries) != 2 {
    t.Fatalf("Failed operations modified vault: %v %v", entries, err)
  }
}

func TestLegacyRoutesRejectCredentials(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  cookie, csrf := fixture.csrf()
  for _, tc := range []struct {
    method, path string
    status int
  }{
    {"GET", "/", 401}, {"GET", "/secrets", 404}, {"POST", "/secrets", 404}, {"PUT", "/secrets/id", 404}, {"DELETE", "/secrets/id", 404},
  } {
    req := httptest.NewRequest(tc.method, tc.path, nil)
    req.Header.Set("X-Credentials", base64.StdEncoding.EncodeToString([]byte("production:vault-owner-password")))
    req.Header.Set("Cookie", cookie)
    req.Header.Set("X-Csrf-Token", csrf)
    res := httptest.NewRecorder()
    fixture.router.ServeHTTP(res, req)
    if res.Code != tc.status {
      t.Fatalf("%s %s: got %d want %d", tc.method, tc.path, res.Code, tc.status)
    }
  }
}

func TestProductionHSTSAndNoForwardedTLSOverride(t *testing.T) {
 r := Create("unused-config",t.TempDir(),"",true)
 res := httptest.NewRecorder()
 r.ServeHTTP(res,httptest.NewRequest("GET","https://localhost/",nil))
 if res.Header().Get("Strict-Transport-Security") != "max-age=31536000" { t.Fatal("Unexpected HSTS",res.Header().Get("Strict-Transport-Security")) }
 req := httptest.NewRequest("GET","http://localhost/",nil)
 req.Header.Set("X-Forwarded-Proto","https")
 res = httptest.NewRecorder()
 r.ServeHTTP(res,req)
 if res.Code != http.StatusMovedPermanently { t.Fatal("Forwarded header bypassed TLS",res.Code) }
}
