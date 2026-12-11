package router

import (
  "bytes"
  "crypto/ecdsa"
  "crypto/elliptic"
  "crypto/rand"
  "crypto/sha256"
  "crypto/x509"
  "encoding/base64"
  "encoding/binary"
  "encoding/json"
  "net/http"
  "net/http/httptest"
  "net/url"
  "path/filepath"
  "strings"
  "testing"
  "time"

  "github.com/jarmo/secrets-web/v6/passkeys"
  "github.com/jarmo/secrets/user"
)

const testPasskeyOrigin = "http://localhost:8080"

// Software authenticator for integration tests only. The server verifies the
// real WebAuthn signature, origin and challenge. PRF bytes are simulated;
// hardware/provider compatibility must additionally be tested in a browser.
type testAuthenticator struct {
  key     *ecdsa.PrivateKey
  id      []byte
  prf     []byte
  counter uint32
}

type passkeyChallenge struct {
  Challenge string `json:"challenge"`
  Options   struct {
    PublicKey struct {
      Challenge string `json:"challenge"`
      User      struct {
        ID string `json:"id"`
      } `json:"user"`
    } `json:"publicKey"`
  } `json:"options"`
}

func newTestAuthenticator(t *testing.T) *testAuthenticator {
  t.Helper()
  key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
  if err != nil {
    t.Fatal(err)
  }
  return &testAuthenticator{key: key, id: bytes.Repeat([]byte{0x12}, 32), prf: bytes.Repeat([]byte{0x34}, 32)}
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func (auth *testAuthenticator) clientData(t *testing.T, kind, challenge, origin string) []byte {
  t.Helper()
  data, err := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
  if err != nil {
    t.Fatal(err)
  }
  return data
}

func (auth *testAuthenticator) data(flags byte) []byte {
  rp := sha256.Sum256([]byte("localhost"))
  data := append(append([]byte(nil), rp[:]...), flags)
  return binary.BigEndian.AppendUint32(data, auth.counter)
}

func (auth *testAuthenticator) registration(t *testing.T, challenge passkeyChallenge) map[string]any {
  t.Helper()
  // Fixed CBOR test fixture: COSE EC2 P-256 / ES256 public key.
  cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
  cose = append(cose, auth.key.X.FillBytes(make([]byte, 32))...)
  cose = append(cose, 0x22, 0x58, 0x20)
  cose = append(cose, auth.key.Y.FillBytes(make([]byte, 32))...)
  data := append(auth.data(0x45), make([]byte, 16)...)
  data = binary.BigEndian.AppendUint16(data, uint16(len(auth.id)))
  data = append(data, auth.id...)
  data = append(data, cose...)
  // CBOR map {"fmt":"none", "authData": data, "attStmt": {}}.
  attestation := []byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(data))}
  attestation = append(attestation, data...)
  attestation = append(attestation, 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0)
  public, err := x509.MarshalPKIXPublicKey(&auth.key.PublicKey)
  if err != nil {
    t.Fatal(err)
  }
  return map[string]any{
    "id": b64(auth.id), "rawId": b64(auth.id), "type": "public-key",
    "response": map[string]any{
      "clientDataJSON":    b64(auth.clientData(t, "webauthn.create", challenge.Options.PublicKey.Challenge, testPasskeyOrigin)),
      "attestationObject": b64(attestation), "authenticatorData": b64(data), "publicKeyAlgorithm": -7, "publicKey": b64(public),
    },
    "clientExtensionResults": map[string]any{"prf": map[string]any{"enabled": true}},
  }
}

func (auth *testAuthenticator) assertion(t *testing.T, challenge passkeyChallenge, origin string, flags byte, prf []byte) map[string]any {
  t.Helper()
  auth.counter++
  data := auth.data(flags)
  client := auth.clientData(t, "webauthn.get", challenge.Options.PublicKey.Challenge, origin)
  clientHash := sha256.Sum256(client)
  digest := sha256.Sum256(append(append([]byte(nil), data...), clientHash[:]...))
  signature, err := ecdsa.SignASN1(rand.Reader, auth.key, digest[:])
  if err != nil {
    t.Fatal(err)
  }
  return map[string]any{
    "id": b64(auth.id), "rawId": b64(auth.id), "type": "public-key",
    "response":               map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(signature)},
    "clientExtensionResults": map[string]any{"prf": map[string]any{"results": map[string]string{"first": b64(prf)}}},
  }
}

func postPasskey(t *testing.T, fixture *userWebTestFixture, path, cookie, csrf, tab, origin string, payload any, expected int) *httptest.ResponseRecorder {
  t.Helper()
  data, err := json.Marshal(payload)
  if err != nil {
    t.Fatal(err)
  }
  req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(data))
  req.Header.Set("Cookie", cookie)
  req.Header.Set("Content-Type", "application/json")
  req.Header.Set("X-Csrf-Token", csrf)
  req.Header.Set("X-Tab-Token", tab)
  req.Header.Set("Origin", origin)
  recorder := httptest.NewRecorder()
  fixture.router.ServeHTTP(recorder, req)
  if recorder.Code != expected {
    t.Fatalf("%s returned %d, expected %d: %s", path, recorder.Code, expected, recorder.Body.String())
  }
  return recorder
}

func parsePasskeyChallenge(t *testing.T, response *httptest.ResponseRecorder) passkeyChallenge {
  t.Helper()
  var challenge passkeyChallenge
  if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil || challenge.Challenge == "" || challenge.Options.PublicKey.Challenge == "" {
    t.Fatalf("Invalid challenge: %v", err)
  }
  return challenge
}

func enableTestPasskeys(t *testing.T, fixture *userWebTestFixture) *passkeys.Service {
  t.Helper()
  service, err := passkeys.New(fixture.usersDirectory, testPasskeyOrigin, false)
  if err != nil {
    t.Fatal(err)
  }
  fixture.router = CreateWithPasskeys(filepath.Join(filepath.Dir(fixture.usersDirectory), "config.json"), fixture.usersDirectory, "", false, service)
  return service
}

func TestPasskeyLoginFailureMessage(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  enableTestPasskeys(t, fixture)
  csrfCookie, csrf := fixture.csrf()
  expected := "Unable to log in with a passkey. Check your username and use a registered passkey, or log in with your password to set one up in Settings."
  for _, username := range []string{"bob", "unknown-user"} {
    response := postPasskey(t, fixture, "/login/passkey/begin", csrfCookie, csrf, fixture.tabToken, testPasskeyOrigin, map[string]string{"username": username}, http.StatusBadRequest)
    if response.Body.String() != expected {
      t.Fatalf("Unexpected passkey login failure message: %q", response.Body.String())
    }
  }
  response := postPasskey(t, fixture, "/login/passkey/finish", csrfCookie, csrf, fixture.tabToken, testPasskeyOrigin, map[string]string{"challenge": "expired"}, http.StatusBadRequest)
  if response.Body.String() != expected {
    t.Fatalf("Unexpected passkey assertion failure message: %q", response.Body.String())
  }
}

func TestPasskeyEnrollmentLoginReminderAndRemoval(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  if page := fixture.send("GET", "/", "", "", ""); strings.Contains(page.Body.String(), `id="auth-method"`) {
    t.Fatal("Passkeys enabled without configuration")
  }
  service := enableTestPasskeys(t, fixture)
  csrfCookie, csrf := fixture.csrf()
  userCookie, sessionCSRF := fixture.loginWithCSRF(csrfCookie, csrf)
  if page := fixture.send("GET", "/settings", "", userCookie, ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Add passkey") || !strings.Contains(page.Body.String(), "Passkeys (0)") || !strings.Contains(page.Body.String(), "No passkeys yet") || strings.Contains(page.Body.String(), `id="verify-password"`) {
    t.Fatal("Empty passkey settings are incorrect")
  }
  if page := fixture.send("GET", "/verify-password", "", userCookie, ""); page.Code != http.StatusSeeOther || page.Header().Get("Location") != "/vaults" {
    t.Fatal("Password login should not show a reminder")
  }
  post := func(path, cookie string, payload any, status int) *httptest.ResponseRecorder {
    token := sessionCSRF
    if cookie == csrfCookie { token = csrf }
    return postPasskey(t, fixture, path, cookie, token, fixture.tabToken, testPasskeyOrigin, payload, status)
  }
  post("/settings/passkeys/begin", userCookie, map[string]string{"name": "Laptop", "password": "wrong password"}, http.StatusBadRequest)
  auth := newTestAuthenticator(t)
  registration := parsePasskeyChallenge(t, post("/settings/passkeys/begin", userCookie, map[string]string{"name": "Laptop", "password": fixture.userPassword}, http.StatusOK))
  enrollment := parsePasskeyChallenge(t, post("/settings/passkeys/register", userCookie, map[string]any{"challenge": registration.Challenge, "credential": auth.registration(t, registration)}, http.StatusOK))
  post("/settings/passkeys/finish", userCookie, map[string]any{"challenge": enrollment.Challenge, "password": fixture.userPassword, "credential": auth.assertion(t, enrollment, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
  records, err := service.Store.Load(fixture.bob)
  if err != nil || len(records.Keys) != 1 {
    t.Fatalf("No enrolled passkey: %v", err)
  }
  if records.PasswordReminder(fixture.bob, time.Now()) {
    t.Fatal("Enrollment did not restart the password verification period")
  }
  if page := fixture.send("GET", "/settings", "", userCookie, ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Passkeys (1)") || !strings.Contains(page.Body.String(), "Laptop") || strings.Contains(page.Body.String(), "No passkeys yet") || strings.Contains(page.Body.String(), `id="verify-password"`) {
    t.Fatal("Enrolled passkey settings are incorrect")
  }
  if err := service.Store.Update(fixture.bob, func(records *user.PasskeyRecords) error {
    records.LastPasswordVerification = time.Now().Add(-31 * 24 * time.Hour)
    return nil
  }); err != nil {
    t.Fatal(err)
  }
  login := func() passkeyChallenge {
    return parsePasskeyChallenge(t, post("/login/passkey/begin", csrfCookie, map[string]string{"username": "BOB"}, http.StatusOK))
  }
  // Reject an assertion with the wrong origin, missing UV and wrong PRF.
  for _, test := range []struct {
    origin string
    flags  byte
    prf    []byte
  }{
    {"http://evil.example", 0x05, auth.prf}, {testPasskeyOrigin, 0x01, auth.prf}, {testPasskeyOrigin, 0x05, bytes.Repeat([]byte{9}, 32)},
  } {
    challenge := login()
    post("/login/passkey/finish", csrfCookie, map[string]any{"challenge": challenge.Challenge, "credential": auth.assertion(t, challenge, test.origin, test.flags, test.prf)}, http.StatusBadRequest)
  }
  challenge := login()
  assertion := map[string]any{"challenge": challenge.Challenge, "credential": auth.assertion(t, challenge, testPasskeyOrigin, 0x05, auth.prf)}
  postPasskey(t, fixture, "/login/passkey/finish", csrfCookie, csrf, b64(bytes.Repeat([]byte{0x09}, 32)), testPasskeyOrigin, assertion, http.StatusBadRequest)
  response := post("/login/passkey/finish", csrfCookie, assertion, http.StatusNoContent)
  passkeyCookie := response.Header().Get("Set-Cookie")
  sessionCSRF = response.Header().Get("X-Csrf-Token")
  if sessionCSRF == "" || sessionCSRF == csrf { t.Fatal("Passkey login did not rotate CSRF") }
  post("/login/passkey/finish", csrfCookie, assertion, http.StatusBadRequest) // challenge cannot be replayed
  reminder := fixture.send("GET", "/verify-password", "", passkeyCookie, "")
  if reminder.Code != http.StatusOK || !strings.Contains(reminder.Body.String(), "Danger:") || !strings.Contains(reminder.Body.String(), "Not now") || strings.Contains(reminder.Body.String(), "API token") {
    t.Fatal("Overdue reminder is missing or exposes vault contents")
  }
  // The reminder is voluntary: following Not now must not change the timestamp.
  vault := fixture.send("GET", "/vaults/production", "", passkeyCookie, "")
  if vault.Code != http.StatusOK || strings.Contains(vault.Body.String(), "Danger:") || !strings.Contains(vault.Body.String(), "API token") {
    t.Fatal("Reminder blocked vault access or leaked into the vault page")
  }
  if page := fixture.send("GET", "/settings", "", passkeyCookie, ""); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "Danger:") || strings.Contains(page.Body.String(), `id="verify-password"`) {
    t.Fatal("Reminder leaked into settings")
  }
  if records, err := service.Store.Load(fixture.bob); err != nil || !records.PasswordReminder(fixture.bob, time.Now()) {
    t.Fatal("Skipping the reminder incorrectly verified the password", err)
  }
  post("/verify-password", passkeyCookie, map[string]string{"password": "wrong"}, http.StatusBadRequest)
  if page := fixture.send("GET", "/verify-password", "", passkeyCookie, ""); page.Code != http.StatusOK {
    t.Fatal("Wrong password cleared reminder")
  }
  post("/verify-password", passkeyCookie, map[string]string{"password": fixture.userPassword}, http.StatusNoContent)
  if page := fixture.send("GET", "/verify-password", "", passkeyCookie, ""); page.Code != http.StatusSeeOther || page.Header().Get("Location") != "/vaults" {
    t.Fatal("Reminder did not clear after password verification")
  }
  if result := fixture.send("POST", "/settings/password", "newPassword=some+other+password&confirmation=some+other+password", passkeyCookie, sessionCSRF); result.Code != http.StatusBadRequest {
    t.Fatal("Passkey allowed password reset")
  }
  post("/settings/passkeys/remove", passkeyCookie, map[string]string{"password": "wrong", "id": records.Keys[0].ID}, http.StatusBadRequest)
  post("/settings/passkeys/remove", passkeyCookie, map[string]string{"password": fixture.userPassword, "id": records.Keys[0].ID}, http.StatusNoContent)
  if result := fixture.send("GET", "/session/status", "", passkeyCookie, ""); result.Code != http.StatusUnauthorized {
    t.Fatal("Removed passkey session remained active")
  }
  if records, err := service.Store.Load(fixture.bob); err != nil || len(records.Keys) != 0 {
    t.Fatal("Passkey not removed", err)
  }
  if _, _, err := user.Authenticate(fixture.usersDirectory, "bob", []byte(fixture.userPassword)); err != nil {
    t.Fatal("Passkey removal broke CLI password access", err)
  }
}

func TestRemovePasskeyPreservesUnrelatedSession(t *testing.T) {
  for _, passkeyLogin := range []bool{false, true} {
    name := "password session"
    if passkeyLogin {
      name = "different passkey session"
    }
    t.Run(name, func(t *testing.T) {
      fixture := newUserWebTestFixture(t)
      service := enableTestPasskeys(t, fixture)
      csrfCookie, csrf := fixture.csrf()
      cookie, sessionCSRF := fixture.loginWithCSRF(csrfCookie, csrf)
      post := func(path, cookie string, payload any, status int) *httptest.ResponseRecorder {
        token := sessionCSRF
    if cookie == csrfCookie { token = csrf }
    return postPasskey(t, fixture, path, cookie, token, fixture.tabToken, testPasskeyOrigin, payload, status)
      }
      authenticators := []*testAuthenticator{newTestAuthenticator(t), newTestAuthenticator(t)}
      authenticators[1].id = bytes.Repeat([]byte{0x56}, 32)
      for i, auth := range authenticators {
        registration := parsePasskeyChallenge(t, post("/settings/passkeys/begin", cookie, map[string]string{"name": []string{"Laptop", "Phone"}[i], "password": fixture.userPassword}, http.StatusOK))
        enrollment := parsePasskeyChallenge(t, post("/settings/passkeys/register", cookie, map[string]any{"challenge": registration.Challenge, "credential": auth.registration(t, registration)}, http.StatusOK))
        post("/settings/passkeys/finish", cookie, map[string]any{"challenge": enrollment.Challenge, "password": fixture.userPassword, "credential": auth.assertion(t, enrollment, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
      }
      if passkeyLogin {
        challenge := parsePasskeyChallenge(t, post("/login/passkey/begin", csrfCookie, map[string]string{"username": "bob"}, http.StatusOK))
        auth := authenticators[0]
        response := post("/login/passkey/finish", csrfCookie, map[string]any{"challenge": challenge.Challenge, "credential": auth.assertion(t, challenge, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
        cookie = response.Header().Get("Set-Cookie")
        sessionCSRF = response.Header().Get("X-Csrf-Token")
      }
      removed := authenticators[1]
      // A pending assertion must not revive a removed credential.
      challenge := parsePasskeyChallenge(t, post("/login/passkey/begin", csrfCookie, map[string]string{"username": "bob"}, http.StatusOK))
      post("/settings/passkeys/remove", cookie, map[string]string{"password": "wrong", "id": b64(removed.id)}, http.StatusBadRequest)
      post("/settings/passkeys/remove", cookie, map[string]string{"password": fixture.userPassword, "id": b64(removed.id)}, http.StatusNoContent)
      post("/login/passkey/finish", csrfCookie, map[string]any{"challenge": challenge.Challenge, "credential": removed.assertion(t, challenge, testPasskeyOrigin, 0x05, removed.prf)}, http.StatusBadRequest)
      if result := fixture.send("GET", "/session/status", "", cookie, ""); result.Code != http.StatusNoContent {
        t.Fatal("Removing an unrelated passkey invalidated the session")
      }
      if page := fixture.send("GET", "/settings", "", cookie, ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Passkeys (1)") || strings.Contains(page.Body.String(), `>Phone</span>`) {
        t.Fatal("Settings did not reflect removal")
      }
      if page := fixture.send("GET", "/vaults/production", "", cookie, ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "API token") {
        t.Fatal("Vault unavailable after removal")
      }
      records, err := service.Store.Load(fixture.bob)
      if err != nil || len(records.Keys) != 1 || records.Keys[0].ID != b64(authenticators[0].id) {
        t.Fatal("Incorrect passkey removal", err)
      }
      // Removing the login credential must still invalidate passkey sessions.
      // Password sessions remain valid even when the last passkey is removed.
      post("/settings/passkeys/remove", cookie, map[string]string{"password": fixture.userPassword, "id": b64(authenticators[0].id)}, http.StatusNoContent)
      expected := http.StatusNoContent
      if passkeyLogin {
        expected = http.StatusUnauthorized
      }
      if result := fixture.send("GET", "/session/status", "", cookie, ""); result.Code != expected {
        t.Fatalf("Session status after removing final passkey: %d, expected %d", result.Code, expected)
      }
    })
  }
}

func TestPasskeySettingsNewestFirst(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  service := enableTestPasskeys(t, fixture)
  csrfCookie, csrf := fixture.csrf()
  cookie := fixture.login(csrfCookie, csrf)
  key, err := fixture.bob.Unlock([]byte(fixture.userPassword))
  if err != nil {
    t.Fatal(err)
  }
  if err := service.Store.Update(fixture.bob, func(records *user.PasskeyRecords) error {
    for i, name := range []string{"Old laptop", "New phone", "Middle key"} {
      passkey, err := service.Store.NewPasskey(fixture.bob, key, b64([]byte{byte(i + 1)}), name, json.RawMessage(`{}`), bytes.Repeat([]byte{0x34}, 32))
      if err != nil {
        return err
      }
      passkey.CreatedAt = time.Date(2026, time.January, []int{1, 3, 2}[i], 14, 5, 6, 0, time.UTC)
      records.Keys = append(records.Keys, passkey)
    }
    return nil
  }); err != nil {
    t.Fatal(err)
  }
  page := fixture.send("GET", "/settings", "", cookie, "")
  body := page.Body.String()
  if page.Code != http.StatusOK {
    t.Fatalf("Settings unavailable: %d", page.Code)
  }
  previous := -1
  for _, entry := range []struct{ name, date string }{{"New phone", "2026-01-03"}, {"Middle key", "2026-01-02"}, {"Old laptop", "2026-01-01"}} {
    name := strings.Index(body, `<span class="secret-name">`+entry.name+`</span>`)
    date := strings.Index(body, `datetime="`+entry.date+`T14:05:06Z">`+entry.date+` 14:05</time>`)
    if name <= previous || date <= name || !strings.Contains(body[name:date], `<time class="passkey-date"`) {
      t.Fatalf("Incorrect passkey order or summary date for %s", entry.name)
    }
    summaryEnd := strings.Index(body[date:], "</summary>")
    if summaryEnd < 0 || !strings.Contains(body[date:date+summaryEnd], `class="passkey-delete-icon"`) {
      t.Fatal("Passkey timestamp must precede its delete icon")
    }
    previous = date
  }
  if strings.Count(body, `class="passkey-delete-icon"`) != 3 || strings.Count(body, `class="delete-confirm-body"`) != 3 || strings.Count(body, "Confirm delete") != 3 || strings.Count(body, "Enter your password to remove this passkey.") != 3 {
    t.Fatal("Passkey deletion controls are incorrect")
  }
}

func TestPasskeyOriginAndCSRF(t *testing.T) {
  fixture := newUserWebTestFixture(t)
  enableTestPasskeys(t, fixture)
  cookie, csrf := fixture.csrf()
  postPasskey(t, fixture, "/login/passkey/begin", cookie, "", fixture.tabToken, testPasskeyOrigin, map[string]string{"username": "bob"}, http.StatusPreconditionFailed)
  postPasskey(t, fixture, "/login/passkey/begin", cookie, csrf, fixture.tabToken, "http://evil.example", map[string]string{"username": "bob"}, http.StatusForbidden)
  postPasskey(t, fixture, "/settings/passkeys/begin", cookie, csrf, fixture.tabToken, testPasskeyOrigin, map[string]string{"name": "Laptop", "password": fixture.userPassword}, http.StatusSeeOther)
}

func TestPasswordChangeRevokesPasskeyAndPendingAssertion(t *testing.T) {
  for _, viaWeb := range []bool{false, true} {
    name := "cli"
    if viaWeb { name = "web" }
    t.Run(name, func(t *testing.T) {
      fixture := newUserWebTestFixture(t)
      service := enableTestPasskeys(t, fixture)
      preCookie, preCSRF := fixture.csrf()
      cookie, csrf := fixture.loginWithCSRF(preCookie, preCSRF)
      auth := newTestAuthenticator(t)
      post := func(path, cookie, csrf string, payload any, status int) *httptest.ResponseRecorder {
        return postPasskey(t, fixture, path, cookie, csrf, fixture.tabToken, testPasskeyOrigin, payload, status)
      }
      registration := parsePasskeyChallenge(t, post("/settings/passkeys/begin", cookie, csrf, map[string]string{"name":"Laptop", "password":fixture.userPassword}, http.StatusOK))
      enrollment := parsePasskeyChallenge(t, post("/settings/passkeys/register", cookie, csrf, map[string]any{"challenge":registration.Challenge, "credential":auth.registration(t, registration)}, http.StatusOK))
      post("/settings/passkeys/finish", cookie, csrf, map[string]any{"challenge":enrollment.Challenge, "password":fixture.userPassword, "credential":auth.assertion(t, enrollment, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
      pending := parsePasskeyChallenge(t, post("/login/passkey/begin", preCookie, preCSRF, map[string]string{"username":"bob"}, http.StatusOK))
      const next = "replacement password 456"
      if viaWeb {
        form := url.Values{"currentPassword":{fixture.userPassword}, "newPassword":{next}, "confirmation":{next}}
        if res := fixture.send("POST", "/settings/password", form.Encode(), cookie, csrf); res.Code != http.StatusNoContent { t.Fatalf("Change failed: %d", res.Code) }
      } else if err := user.ChangePassword(fixture.usersDirectory, "bob", []byte(fixture.userPassword), []byte(next)); err != nil { t.Fatal(err) }
      post("/login/passkey/finish", preCookie, preCSRF, map[string]any{"challenge":pending.Challenge, "credential":auth.assertion(t, pending, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusBadRequest)
      post("/login/passkey/begin", preCookie, preCSRF, map[string]string{"username":"bob"}, http.StatusBadRequest)
      if result := fixture.send("GET", "/session/status", "", cookie, ""); result.Code != http.StatusUnauthorized { t.Fatal("Old session survived") }
      form := url.Values{"username":{"bob"}, "password":{next}}
      login := fixture.send("POST", "/login", form.Encode(), preCookie, preCSRF)
      if login.Code != http.StatusNoContent { t.Fatal("New password failed") }
      changed, err := user.Load(fixture.usersDirectory, "bob")
      if err != nil { t.Fatal(err) }
      if records, err := service.Store.Load(changed); err != nil || len(records.Keys) != 0 { t.Fatal("Old passkeys retained", err) }
      // A new enrollment works and remains scoped to the new account record.
      newCookie, newCSRF := login.Header().Get("Set-Cookie"), login.Header().Get("X-Csrf-Token")
      auth = newTestAuthenticator(t)
      registration = parsePasskeyChallenge(t, post("/settings/passkeys/begin", newCookie, newCSRF, map[string]string{"name":"New laptop", "password":next}, http.StatusOK))
      enrollment = parsePasskeyChallenge(t, post("/settings/passkeys/register", newCookie, newCSRF, map[string]any{"challenge":registration.Challenge, "credential":auth.registration(t, registration)}, http.StatusOK))
      post("/settings/passkeys/finish", newCookie, newCSRF, map[string]any{"challenge":enrollment.Challenge, "password":next, "credential":auth.assertion(t, enrollment, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
      challenge := parsePasskeyChallenge(t, post("/login/passkey/begin", preCookie, preCSRF, map[string]string{"username":"bob"}, http.StatusOK))
      post("/login/passkey/finish", preCookie, preCSRF, map[string]any{"challenge":challenge.Challenge, "credential":auth.assertion(t, challenge, testPasskeyOrigin, 0x05, auth.prf)}, http.StatusNoContent)
    })
  }
}
