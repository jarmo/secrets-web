package passkeys

import (
  "encoding/base64"
  "net/http/httptest"
  "strings"
  "testing"
  "time"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/user"
)

func TestExplicitOrigin(t *testing.T) {
  if s, err := New("unused", "", false); s != nil || err != nil {
    t.Fatal("Passkeys should be opt-in")
  }
  for _, test := range []struct {
    origin string
    tls    bool
    valid  bool
  }{
    {"http://localhost:8080", false, true}, {"https://secrets.example.com", true, true},
    {"http://example.com", false, false}, {"http://localhost:8080", true, false}, {"https://example.com", false, false},
    {"https://secrets.example.com/", true, false}, {"https://secrets.example.com?x=1", true, false},
    {"https://alice@secrets.example.com", true, false}, {"https://secrets.example.com:443", true, false},
  } {
    if _, err := New("unused", test.origin, test.tls); (err == nil) != test.valid {
      t.Errorf("Origin %q: %v", test.origin, err)
    }
  }
}

func TestChallengesAreSingleUseAndBound(t *testing.T) {
  s := &Service{pending: map[string]ceremony{}}
  makeContext := func(tab string) *gin.Context {
    c, _ := gin.CreateTestContext(httptest.NewRecorder())
    c.Request = httptest.NewRequest("POST", "/", nil)
    c.Request.Header.Set("X-Tab-Token", base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(tab, 32))))
    c.Request.Header.Set("X-Csrf-Token", "csrf")
    return c
  }
  owner := makeContext("a")
  bind, ok := binding(owner)
  if !ok {
    t.Fatal("Invalid test binding")
  }
  s.pending["expired"] = ceremony{kind: "login", binding: bind, expires: time.Now().Add(-time.Second)}
  if _, err := s.consume(owner, "expired", "login"); err == nil {
    t.Fatal("Expired challenge accepted")
  }
  s.pending["valid"] = ceremony{kind: "login", binding: bind, expires: time.Now().Add(time.Minute), fingerprint: (user.User{}).Fingerprint()}
  if _, err := s.consume(makeContext("b"), "valid", "login"); err == nil {
    t.Fatal("Other tab accepted")
  }
  if _, err := s.consume(owner, "valid", "login"); err != nil {
    t.Fatal(err)
  }
  if _, err := s.consume(owner, "valid", "login"); err == nil {
    t.Fatal("Replayed challenge accepted")
  }
}
