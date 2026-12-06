package router

import (
  "encoding/base64"
  "net/http"
  "net/http/httptest"
  "net/url"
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
  for _, filter := range []string{"second", "scnd", "SECOND-UNIQUE-VALUE", "SCNDUNQVL", second.Id.String(), "SCDUNQVL", "missing"} {
    res := fixture.send("POST", path+"/secrets", url.Values{"filter": {filter}}.Encode(), cookie, csrf)
    if res.Code != http.StatusOK || strings.Contains(res.Body.String(), "first-unique-value") || strings.Contains(res.Body.String(), "second-unique-value") || (strings.Contains(res.Body.String(), ">second</span>") != (filter != "missing" && filter != "SCDUNQVL")) {
      t.Fatalf("Unexpected search response: %d %s", res.Code, res.Body.String())
    }
  }
  page := fixture.send("GET", path, "", cookie, "")
  if page.Code != http.StatusOK || strings.Contains(page.Body.String(), "first-unique-value") || strings.Contains(page.Body.String(), "second-unique-value") {
    t.Fatal("Initial page exposed values")
  }
  res := fixture.send("GET", path+"/"+second.Id.String()+"/value", "", cookie, "")
  if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store, max-age=0" || !strings.Contains(res.Body.String(), "second-unique-value") || strings.Contains(res.Body.String(), "first-unique-value") {
    t.Fatal("Single value retrieval failed")
  }
  if res := fixture.send("GET", path+"/secrets?filter=second", "", cookie, ""); res.Code != http.StatusNotFound {
    t.Fatal("Legacy GET search still enabled", res.Code)
  }
  if res := fixture.send("POST", path+"/secrets?filter=first", "filter=second", cookie, csrf); res.Code != http.StatusOK || strings.Contains(res.Body.String(), ">first</span>") || !strings.Contains(res.Body.String(), ">second</span>") {
    t.Fatal("Query parameter affected search", res.Code)
  }
  if res := fixture.send("POST", path+"/secrets", "filter=second", cookie, ""); res.Code != http.StatusPreconditionFailed {
    t.Fatal("Search missing CSRF accepted", res.Code)
  }
  if res := fixture.send("GET", "/vaults/private/"+second.Id.String()+"/value", "", cookie, ""); res.Code != http.StatusNotFound {
    t.Fatal("Unauthorized vault value", res.Code)
  }
  req := httptest.NewRequest("GET", path+"/"+second.Id.String()+"/value", nil)
  req.Header.Set("Cookie", cookie)
  noTab := httptest.NewRecorder()
  fixture.router.ServeHTTP(noTab, req)
  if noTab.Code == http.StatusOK || strings.Contains(noTab.Body.String(), "second-unique-value") {
    t.Fatal("Missing tab token exposed value")
  }
  if res := fixture.send("GET", path+"/not-a-uuid/value", "", cookie, ""); res.Code != http.StatusBadRequest {
    t.Fatal("Invalid value UUID", res.Code)
  }
  if res := fixture.send("GET", path+"/00000000-0000-0000-0000-000000000000/value", "", cookie, ""); res.Code != http.StatusNotFound {
    t.Fatal("Missing value UUID", res.Code)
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

func TestEmbeddedPublicAssetsExcludeTemplates(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  res := fixture.send("GET", "/public/assets/js/app.js", "", "", "")
  if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "searchList") || res.Header().Get("Cache-Control") != "no-cache" {
    t.Fatal("Missing or stale asset", res.Code)
  }
  res = fixture.send("GET", "/public/templates/views/login.tmpl", "", "", "")
  if res.Code != http.StatusNotFound {
    t.Fatal("Template exposed as public asset", res.Code)
  }
}

func TestSecretFilteringRelevance(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  csrfCookie, csrfToken := fixture.csrf()
  cookie, csrf := fixture.loginWithCSRF(csrfCookie, csrfToken)
  key, err := fixture.bob.Unlock([]byte(fixture.userPassword))
  if err != nil {
    t.Fatal(err)
  }
  entries := []secret.Secret{
    secret.New("Dashboard credentials", "opaque"),
    secret.New("Service config", "host: DASHBOARD\nport: 443"),
    secret.New("Other config", "host: dash-board\nport: 443"),
    secret.New("Other value", "d1234a1234s1234h1234b1234o1234a1234r1234d"),
    secret.New("Split config", "host: dash\nboard"),
  }
  if err := storage.WriteForUser(fixture.productionPath, key, entries); err != nil {
    t.Fatal(err)
  }
  res := fixture.send("POST", "/vaults/production/secrets", url.Values{"filter": {"dashboard"}}.Encode(), cookie, csrf)
  body := res.Body.String()
  if res.Code != http.StatusOK || !strings.Contains(body, ">Dashboard credentials</span>") || !strings.Contains(body, ">Service config</span>") || !strings.Contains(body, ">Other config</span>") || strings.Contains(body, ">Other value</span>") || strings.Contains(body, ">Split config</span>") || strings.Contains(body, "host: DASHBOARD") || strings.Contains(body, "host: dash-board") {
    t.Fatalf("Unexpected search response: %d %s", res.Code, body)
  }
}
