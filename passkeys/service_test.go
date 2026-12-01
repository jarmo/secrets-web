package passkeys

import (
  "encoding/base64"
  "fmt"
  "github.com/go-webauthn/webauthn/webauthn"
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

func TestPendingChallengesArePartitionedByPeerAndPurpose(t *testing.T) {
 s := &Service{pending: map[string]ceremony{}}
 next := 0
 issue := func(peer, kind string) error {
  next++
  c, engine := gin.CreateTestContext(httptest.NewRecorder())
  engine.SetTrustedProxies(nil)
  engine.TrustedPlatform = ""
  c.Request = httptest.NewRequest("POST", "/", nil)
  c.Request.RemoteAddr = peer+":1234"
  c.Request.Header.Set("X-Tab-Token", base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%032d",next))))
  c.Request.Header.Set("X-Csrf-Token", "csrf")
  return s.issue(c, user.User{}, kind, &webauthn.SessionData{}, "", nil, nil)
 }
 for i:=0; i<maxPendingChallenges; i++ {
  err := issue("198.51.100.1", "login")
  if (err == nil) != (i < maxPeerChallenges) { t.Fatalf("Peer challenge limit: %d %v", i, err) }
 }
 if err := issue("198.51.100.2", "login"); err != nil { t.Fatal("One peer blocked another",err) }
 // Fill the anonymous login partition using independent peers.
 for i:=0; i<maxLoginChallenges-maxPeerChallenges-1; i++ {
  if err := issue(fmt.Sprintf("203.0.%d.%d",i/256,i%256), "login"); err != nil { t.Fatal(err) }
 }
 if err := issue("192.0.2.1", "login"); err == nil { t.Fatal("Login partition exceeded") }
 if err := issue("192.0.2.1", "register"); err != nil { t.Fatal("Anonymous logins blocked enrollment",err) }
}
