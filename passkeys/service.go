// Package passkeys integrates WebAuthn protocol ceremonies with account key
// wrapping. The library owns the persistent sidecar and its cryptography.
package passkeys

import (
  "bytes"
  "crypto/rand"
  "crypto/sha256"
  "encoding/base64"
  "encoding/json"
  "errors"
  "io"
  "net/http"
  "net/url"
  "strings"
  "sync"
  "time"

  "github.com/jarmo/secrets/crypto"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v5/internal/diagnostics"
  "github.com/go-webauthn/webauthn/protocol"
  "github.com/go-webauthn/webauthn/webauthn"
  "github.com/jarmo/secrets-web/v5/session"
  "github.com/jarmo/secrets-web/v5/middleware"
  "github.com/jarmo/secrets/user"
)

const challengeLifetime = 2 * time.Minute
const maxPendingChallenges = 256
const maxLoginChallenges = 192
const maxPeerChallenges = 8
const maxCeremonyBody = 256 * 1024

// Service has no persistent master key. Pending ceremonies contain only
// public account/credential data, and are bound to the browser tab and CSRF.
type Service struct {
  Store   user.PasskeyStore
  rp      *webauthn.WebAuthn
  mu      sync.Mutex
  pending map[string]ceremony
}

type ceremony struct {
  peer        string
  kind        string
  username    string
  fingerprint [32]byte
  binding     [32]byte
  expires     time.Time
  data        webauthn.SessionData
  name        string
  credential  *webauthn.Credential
}

type request struct {
  Challenge  string          `json:"challenge"`
  Username   string          `json:"username"`
  Password   string          `json:"password"`
  Name       string          `json:"name"`
  ID         string          `json:"id"`
  Credential json.RawMessage `json:"credential"`
}

type relyingUser struct {
  account     user.User
  handle      []byte
  credentials []webauthn.Credential
}

func (u relyingUser) WebAuthnID() []byte                         { return u.handle }
func (u relyingUser) WebAuthnName() string                       { return u.account.Username }
func (u relyingUser) WebAuthnDisplayName() string                { return u.account.Username }
func (u relyingUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// New requires an explicit stable origin. Plain HTTP is allowed only for
// the existing loopback development server at localhost.
func New(directory, origin string, tls bool) (*Service, error) {
  if origin == "" {
    return nil, nil
  }
  parsed, err := url.Parse(origin)
  if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" || origin != parsed.Scheme+"://"+parsed.Host || parsed.Host != strings.ToLower(parsed.Host) {
    return nil, errors.New("WebAuthn origin must be a canonical origin without a path, e.g. https://secrets.example.com")
  }
  if (parsed.Scheme == "https" && parsed.Port() == "443") || (parsed.Scheme == "http" && parsed.Port() == "80") {
    return nil, errors.New("Omit the default port from the WebAuthn origin")
  }
  if (tls && parsed.Scheme != "https") || (!tls && (parsed.Scheme != "http" || parsed.Hostname() != "localhost")) {
    return nil, errors.New("WebAuthn requires HTTPS (http://localhost is allowed only in local development mode)")
  }
  rp, err := webauthn.New(&webauthn.Config{RPID: parsed.Hostname(), RPDisplayName: "Secrets", RPOrigins: []string{origin}})
  if err != nil {
    return nil, err
  }
  return &Service{Store: user.PasskeyStore{Directory: directory, Origin: origin}, rp: rp, pending: make(map[string]ceremony)}, nil
}

func binding(c *gin.Context) ([32]byte, bool) {
  token, ok := session.TabTokenHash(c.GetHeader("X-Tab-Token"))
  if !ok || c.GetHeader("X-Csrf-Token") == "" {
    return [32]byte{}, false
  }
  return sha256.Sum256(append(token[:], []byte(c.GetHeader("X-Csrf-Token"))...)), true
}

func (s *Service) issue(c *gin.Context, account user.User, kind string, data *webauthn.SessionData, name string, credential *webauthn.Credential, options any) error {
  bind, ok := binding(c)
  if !ok {
    return errors.New("Missing tab authorization")
  }
  random := make([]byte, 32)
  if _, err := rand.Read(random); err != nil {
    return err
  }
  id := base64.RawURLEncoding.EncodeToString(random)
  now := time.Now()
  s.mu.Lock()
  for key, entry := range s.pending {
    if !now.Before(entry.expires) || entry.binding == bind {
      delete(s.pending, key)
    }
  }
  peer := middleware.AuthPeer(c)
  count, peerCount := 0, 0
  limit := maxPendingChallenges - maxLoginChallenges
  if kind == "login" { limit = maxLoginChallenges }
  for _, entry := range s.pending {
    if (kind == "login") == (entry.kind == "login") {
      count++
      if entry.peer == peer { peerCount++ }
    }
  }
  if count >= limit || peerCount >= maxPeerChallenges {
    s.mu.Unlock()
    return errors.New("Too many pending challenges")
  }
  s.pending[id] = ceremony{peer: peer, kind: kind, username: account.Username, fingerprint: account.Fingerprint(), binding: bind, expires: now.Add(challengeLifetime), data: *data, name: name, credential: credential}
  s.mu.Unlock()
  time.AfterFunc(challengeLifetime, func() { s.mu.Lock(); delete(s.pending, id); s.mu.Unlock() })
  c.JSON(http.StatusOK, gin.H{"challenge": id, "options": options})
  return nil
}

func (s *Service) consume(c *gin.Context, id, kind string) (ceremony, error) {
  bind, ok := binding(c)
  if !ok {
    return ceremony{}, errors.New("Missing tab authorization")
  }
  s.mu.Lock()
  entry, found := s.pending[id]
  // Never let a different tab consume somebody else's pending ceremony.
  if found && entry.binding == bind {
    delete(s.pending, id)
  }
  s.mu.Unlock()
  if !found || entry.binding != bind || entry.kind != kind || !time.Now().Before(entry.expires) {
    return ceremony{}, errors.New("Invalid or expired passkey challenge")
  }
  return entry, nil
}

func (s *Service) decode(c *gin.Context) (request, bool) {
  var body request
  if c.GetHeader("Origin") != s.Store.Origin {
    diagnostics.Reason(c, "passkey_origin_rejected")
    c.String(http.StatusForbidden, "Invalid origin")
    return body, false
  }
  if _, ok := binding(c); !ok {
    diagnostics.Reason(c, "passkey_tab_authorization_failed")
    c.String(http.StatusBadRequest, "Missing tab authorization")
    return body, false
  }
  c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxCeremonyBody)
  decoder := json.NewDecoder(c.Request.Body)
  decoder.DisallowUnknownFields()
  if err := decoder.Decode(&body); err != nil || decoder.Decode(new(any)) != io.EOF || len(body.Password) > 1024 || len(body.Username) > 64 || len(body.Name) > 128 || len(body.Challenge) > 43 || len(body.ID) > 1366 {
    diagnostics.Reason(c, "invalid_passkey_request")
    c.String(http.StatusBadRequest, "Invalid passkey request")
    return body, false
  }
  if !middleware.AcquireAuth(c) { return body, false }
  return body, true
}

func fail(c *gin.Context, reason string, err error) {
  diagnostics.Failure(c, reason, err)
  c.String(http.StatusBadRequest, "Passkey operation failed. Check your password or try a compatible authenticator.")
}

func failLogin(c *gin.Context, reason string, err error) {
  diagnostics.Failure(c, reason, err)
  c.String(http.StatusBadRequest, "Unable to log in with a passkey. Check your username and use a registered passkey, or log in with your password to set one up in Settings.")
}

var errPasskeyAlreadyEnrolled = errors.New("This passkey is already registered for your account. Use a different passkey to add another one.")

func (s *Service) adapter(account user.User, records user.PasskeyRecords) (relyingUser, error) {
  u := relyingUser{account: account, handle: s.Store.Handle(account)}
  for _, key := range records.Keys {
    var credential webauthn.Credential
    if err := json.Unmarshal(key.Credential, &credential); err != nil {
      return u, err
    }
    if credentialID(&credential) != key.ID || len(credential.PublicKey) == 0 {
      return u, errors.New("Invalid passkey credential")
    }
    u.credentials = append(u.credentials, credential)
  }
  return u, nil
}

func credentialID(credential *webauthn.Credential) string {
  return base64.RawURLEncoding.EncodeToString(credential.ID)
}

func (s *Service) currentAccount(c *gin.Context, password string) (user.User, *crypto.IdentityPrivateKey, error) {
  current := c.MustGet("userSession").(session.UserSession)
  account, err := user.Load(s.Store.Directory, current.Username)
  if err != nil { return account, nil, err }
  key, err := account.Unlock([]byte(password))
  if err != nil {
    return account, nil, err
  }
  if !key.PublicKey().Equal(current.PrivateKey.PublicKey()) {
    return account, nil, errors.New("Account changed")
  }
  return account, key, nil
}

func (s *Service) checkAccount(entry ceremony) (user.User, error) {
  account, err := user.Load(s.Store.Directory, entry.username)
  if err != nil {
    return account, err
  }
  if account.Fingerprint() != entry.fingerprint {
    return account, errors.New("Account changed")
  }
  return account, nil
}

func (s *Service) BeginRegistration(c *gin.Context) {
  body, ok := s.decode(c)
  if !ok {
    return
  }
  name := strings.TrimSpace(body.Name)
  if name == "" {
    fail(c, "passkey_name_required", nil)
    return
  }
  account, _, err := s.currentAccount(c, body.Password)
  if err != nil {
    fail(c, "password_confirmation_failed", err)
    return
  }
  records, err := s.Store.Load(account)
  if err != nil {
    fail(c, "passkey_records_read_failed", err)
    return
  }
  u, err := s.adapter(account, records)
  if err != nil {
    fail(c, "passkey_records_invalid", err)
    return
  }
  exclusions := make([]protocol.CredentialDescriptor, 0, len(u.credentials))
  for _, credential := range u.credentials {
    exclusions = append(exclusions, credential.Descriptor())
  }
  options, data, err := s.rp.BeginRegistration(u,
    webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementPreferred}),
    webauthn.WithExclusions(exclusions), webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()))
  if err != nil || s.issue(c, account, "register", data, name, nil, options) != nil {
    fail(c, "passkey_registration_begin_failed", err)
  }
}

func credentialRequest(raw json.RawMessage) *http.Request {
  // The protocol library parses only the actual WebAuthn response, not our
  // request envelope. No credential data is written to request logs.
  req, _ := http.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
  req.Header.Set("Content-Type", "application/json")
  return req
}

func (s *Service) FinishRegistration(c *gin.Context) {
  body, ok := s.decode(c)
  if !ok {
    return
  }
  entry, err := s.consume(c, body.Challenge, "register")
  if err != nil || c.MustGet("userSession").(session.UserSession).Username != entry.username {
    fail(c, "passkey_challenge_invalid", err)
    return
  }
  account, err := s.checkAccount(entry)
  if err != nil {
    fail(c, "passkey_account_changed", err)
    return
  }
  records, err := s.Store.Load(account)
  if err != nil {
    fail(c, "passkey_records_read_failed", err)
    return
  }
  u, err := s.adapter(account, records)
  if err != nil {
    fail(c, "passkey_records_invalid", err)
    return
  }
  credential, err := s.rp.FinishRegistration(u, entry.data, credentialRequest(body.Credential))
  if err != nil {
    fail(c, "passkey_registration_rejected", err)
    return
  }
  if _, exists := records.Find(credentialID(credential)); exists {
    diagnostics.Reason(c, "passkey_already_enrolled")
    c.String(http.StatusBadRequest, errPasskeyAlreadyEnrolled.Error())
    return
  }
  // A separate assertion proves this credential can supply a PRF result.
  // Do not persist enrollment until that assertion and password check pass.
  u.credentials = []webauthn.Credential{*credential}
  if err := s.beginAssertion(c, account, u, "enroll", entry.name, credential); err != nil {
    fail(c, "passkey_enrollment_assertion_begin_failed", err)
  }
}

func (s *Service) beginAssertion(c *gin.Context, account user.User, u relyingUser, kind, name string, credential *webauthn.Credential) error {
  if len(u.credentials) == 0 {
    return errors.New("No passkeys enrolled")
  }
  options, data, err := s.rp.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired),
    webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: s.Store.Salt(account)})))
  if err != nil {
    return err
  }
  return s.issue(c, account, kind, data, name, credential, options)
}

func prfResult(raw json.RawMessage) ([]byte, error) {
  var response struct {
    Extensions struct {
      PRF struct {
        Results struct {
          First string `json:"first"`
        } `json:"results"`
      } `json:"prf"`
    } `json:"clientExtensionResults"`
  }
  if err := json.Unmarshal(raw, &response); err != nil {
    return nil, err
  }
  result, err := base64.RawURLEncoding.Strict().DecodeString(response.Extensions.PRF.Results.First)
  if err != nil || len(result) != 32 {
    return nil, errors.New("Authenticator did not return a PRF result")
  }
  return result, nil
}

func (s *Service) FinishEnrollment(c *gin.Context) {
  body, ok := s.decode(c)
  if !ok {
    return
  }
  entry, err := s.consume(c, body.Challenge, "enroll")
  if err != nil || entry.credential == nil || c.MustGet("userSession").(session.UserSession).Username != entry.username {
    fail(c, "passkey_challenge_invalid", err)
    return
  }
  account, privateKey, err := s.currentAccount(c, body.Password)
  if err != nil || account.Fingerprint() != entry.fingerprint {
    fail(c, "password_confirmation_or_account_changed", err)
    return
  }
  u := relyingUser{account: account, handle: s.Store.Handle(account), credentials: []webauthn.Credential{*entry.credential}}
  credential, err := s.rp.FinishLogin(u, entry.data, credentialRequest(body.Credential))
  if err != nil || credential.Authenticator.CloneWarning {
    fail(c, "passkey_enrollment_assertion_rejected", err)
    return
  }
  prf, err := prfResult(body.Credential)
  if err != nil {
    diagnostics.Reason(c, "passkey_prf_unavailable")
    c.String(http.StatusBadRequest, "This authenticator does not support PRF passwordless unlocking. Use another passkey or your password.")
    return
  }
  defer clear(prf)
  raw, err := json.Marshal(credential)
  if err != nil {
    fail(c, "passkey_credential_encoding_failed", err)
    return
  }
  key, err := s.Store.NewPasskey(account, privateKey, credentialID(credential), entry.name, raw, prf)
  if err != nil {
    fail(c, "passkey_wrap_failed", err)
    return
  }
  if _, err := s.Store.Unlock(account, key, prf); err != nil {
    fail(c, "passkey_unlock_failed", err)
    return
  }
  err = s.Store.Update(account, func(records *user.PasskeyRecords) error {
    if _, found := records.Find(key.ID); found {
      return errPasskeyAlreadyEnrolled
    }
    records.Keys = append(records.Keys, key)
    records.VerifyPassword(account, time.Now())
    return nil
  })
  if errors.Is(err, errPasskeyAlreadyEnrolled) {
    diagnostics.Reason(c, "passkey_already_enrolled")
    c.String(http.StatusBadRequest, errPasskeyAlreadyEnrolled.Error())
    return
  }
  if err != nil {
    fail(c, "passkey_enrollment_save_failed", err)
    return
  }
  c.Status(http.StatusNoContent)
}

func (s *Service) BeginLogin(c *gin.Context) {
  body, ok := s.decode(c)
  if !ok {
    return
  }
  account, err := user.Load(s.Store.Directory, body.Username)
  if err != nil {
    failLogin(c, "passkey_account_read_failed", err)
    return
  }
  records, err := s.Store.Load(account)
  if err != nil {
    failLogin(c, "passkey_records_read_failed", err)
    return
  }
  u, err := s.adapter(account, records)
  if err != nil {
    failLogin(c, "passkey_records_invalid", err)
    return
  }
  if len(u.credentials) == 0 {
    failLogin(c, "no_passkeys_enrolled", nil)
    return
  }
  if err := s.beginAssertion(c, account, u, "login", "", nil); err != nil {
    failLogin(c, "passkey_login_begin_failed", err)
  }
}

func (s *Service) FinishLogin(active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    body, ok := s.decode(c)
    if !ok {
      return
    }
    entry, err := s.consume(c, body.Challenge, "login")
    if err != nil {
      failLogin(c, "passkey_challenge_invalid", err)
      return
    }
    account, err := s.checkAccount(entry)
    if err != nil {
      failLogin(c, "passkey_account_changed", err)
      return
    }
    prf, err := prfResult(body.Credential)
    if err != nil {
      failLogin(c, "passkey_prf_unavailable", err)
      return
    }
    defer clear(prf)
    var privateKey *crypto.IdentityPrivateKey
    var used user.Passkey
    failureReason := "passkey_login_update_failed"
    err = s.Store.Update(account, func(records *user.PasskeyRecords) error {
      // Re-read under the lock before signature verification and counter
      // update, so a removed credential cannot be resurrected by login.
      u, err := s.adapter(account, *records)
      if err != nil {
        failureReason = "passkey_records_invalid"
        return err
      }
      credential, err := s.rp.FinishLogin(u, entry.data, credentialRequest(body.Credential))
      if err != nil {
        failureReason = "passkey_assertion_rejected"
        return err
      }
      if credential.Authenticator.CloneWarning {
        failureReason = "passkey_counter_regression"
        return errors.New("Authenticator counter regression")
      }
      for i, key := range records.Keys {
        if key.ID != credentialID(credential) {
          continue
        }
        privateKey, err = s.Store.Unlock(account, key, prf)
        if err != nil {
          failureReason = "passkey_unlock_failed"
          return err
        }
        records.Keys[i].Credential, err = json.Marshal(credential)
        used = records.Keys[i]
        return err
      }
      failureReason = "passkey_revoked"
      return errors.New("Passkey removed")
    })
    if err != nil {
      failLogin(c, failureReason, err)
      return
    }
    if err := active.LoginWithPasskey(c, account, privateKey, s.Store.Origin, used); err != nil {
      failLogin(c, "session_creation_failed", err)
      return
    }
    c.Status(http.StatusNoContent)
  }
}

func (s *Service) Remove(active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    body, ok := s.decode(c)
    if !ok {
      return
    }
    account, _, err := s.currentAccount(c, body.Password)
    if err != nil {
      fail(c, "password_confirmation_failed", err)
      return
    }
    err = s.Store.Update(account, func(records *user.PasskeyRecords) error {
      for i, key := range records.Keys {
        if key.ID == body.ID {
          records.Keys = append(records.Keys[:i], records.Keys[i+1:]...)
          records.VerifyPassword(account, time.Now())
          return nil
        }
      }
      return errors.New("Passkey not found")
    })
    if err != nil {
      fail(c, "passkey_removal_failed", err)
      return
    }
    // Only invalidate the session if its authentication credential is no
    // longer valid. Removal itself succeeded regardless of session validity.
    active.Valid(c)
    c.Status(http.StatusNoContent)
  }
}

func (s *Service) VerifyPassword(active *session.UserSessions) gin.HandlerFunc {
  return func(c *gin.Context) {
    body, ok := s.decode(c)
    if !ok { return }
    current := c.MustGet("userSession").(session.UserSession)
    if !current.PrivateKey.Hybrid() {
      // A legacy passkey cannot encrypt a fresh ML-KEM key under the password.
      // Password confirmation supplies that password and replaces this session.
      account, key, err := user.Authenticate(s.Store.Directory, current.Username, []byte(body.Password))
      if err != nil {
        fail(c, "password_confirmation_failed", err)
        return
      }
      if !key.PublicKey().SameClassicalIdentity(current.PrivateKey.PublicKey()) {
        fail(c, "password_confirmation_failed", errors.New("Account changed"))
        return
      }
      if err := active.Login(c, account, key); err != nil {
        fail(c, "session_creation_failed", err)
        return
      }
      c.Status(http.StatusNoContent)
      return
    }
    account, _, err := s.currentAccount(c, body.Password)
    if err != nil {
      fail(c, "password_confirmation_failed", err)
      return
    }
    err = s.Store.Update(account, func(records *user.PasskeyRecords) error {
      if len(records.Keys) == 0 { return errors.New("No passkeys enrolled") }
      records.VerifyPassword(account, time.Now())
      return nil
    })
    if err != nil {
      fail(c, "password_verification_record_failed", err)
      return
    }
    c.Status(http.StatusNoContent)
  }
}
