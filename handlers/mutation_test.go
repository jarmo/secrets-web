package handlers

import (
  "net/http"
  "net/http/httptest"
  "path/filepath"
  "strings"
  "testing"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/user"
  "github.com/jarmo/secrets-web/v3/session"
)

func TestMutationsIgnoreStaleRequestSnapshot(t *testing.T) {
  password := []byte("alice-password")
  alice, err := user.New("alice", password)
  if err != nil {
    t.Fatal(err)
  }
  key, err := alice.Unlock(password)
  if err != nil {
    t.Fatal(err)
  }
  path := filepath.Join(t.TempDir(), "vault.json")
  if err := storage.InitializeForUser(path, alice.Identity); err != nil {
    t.Fatal(err)
  }
  first, err := storage.AddSecret(path, key, "first", "old")
  if err != nil {
    t.Fatal(err)
  }
  second, err := storage.AddSecret(path, key, "second", "delete me")
  if err != nil {
    t.Fatal(err)
  }
  stale, err := storage.ReadForUser(path, key)
  if err != nil {
    t.Fatal(err)
  }
  if _, err := storage.AddSecret(path, key, "external", "keep me"); err != nil {
    t.Fatal(err)
  }

  // Simulate requests that already passed vault middleware before another
  // writer saved changes. Handlers must never save the stale snapshot.
  r := gin.New()
  r.Use(session.CreateCookie(false))
  r.Use(func(c *gin.Context) {
    c.Set("session", session.Vault{Name: "production", Path: path, UserKey: key, Secrets: stale})
    c.Next()
  })
  r.POST("/vaults/production", Create)
  r.PUT("/vaults/production/:id", Edit)
  r.DELETE("/vaults/production/:id", Delete)
  for _, request := range []struct{ method, path, body string }{
    {http.MethodPost, "/vaults/production", "name=web&value=added"},
    {http.MethodPut, "/vaults/production/"+first.Id.String(), "name=first&value=edited"},
    {http.MethodDelete, "/vaults/production/"+second.Id.String(), ""},
  } {
    req := httptest.NewRequest(request.method, request.path, strings.NewReader(request.body))
    req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
    response := httptest.NewRecorder()
    r.ServeHTTP(response, req)
    if response.Code != http.StatusSeeOther {
      t.Fatalf("Mutation %s failed: %d", request.method, response.Code)
    }
  }
  entries, err := storage.ReadForUser(path, key)
  if err != nil || len(entries) != 3 {
    t.Fatalf("Lost concurrent updates: %v, %v", entries, err)
  }
  values := make(map[string]string)
  for _, entry := range entries {
    values[entry.Name] = entry.Value
  }
  if values["first"] != "edited" || values["external"] != "keep me" || values["web"] != "added" {
    t.Fatalf("Incorrect final contents: %v", values)
  }
}
