package router

import (
	"encoding/base64"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jarmo/secrets/user"
)

func TestUserLoginAndSessions(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	send := fixture.send
	userPassword := fixture.userPassword
	csrfCookie, csrfToken := fixture.csrf()
	credentials := url.Values{"username": {"BoB"}, "password": {userPassword}}.Encode()
	if result := send("POST", "/login", credentials, csrfCookie, ""); result.Code != http.StatusPreconditionFailed {
		t.Fatalf("Login without CSRF token: %d", result.Code)
	}
	if result := send("POST", "/login", url.Values{"username": {"bob"}, "password": {"wrong"}}.Encode(), csrfCookie, csrfToken); result.Code != http.StatusUnauthorized || !strings.Contains(result.Body.String(), "Invalid username or password") {
		t.Fatalf("Login with invalid password: %d", result.Code)
	}
	if result := send("POST", "/login", url.Values{"username": {"pending"}, "password": {userPassword}}.Encode(), csrfCookie, csrfToken); result.Code != http.StatusUnauthorized || !strings.Contains(result.Body.String(), "Invalid username or password") {
		t.Fatalf("Pending user logged in: %d", result.Code)
	}
	if result := send("POST", "/login", url.Values{"username": {"bob"}, "password": {"vault-password"}}.Encode(), csrfCookie, csrfToken); result.Code != http.StatusUnauthorized {
		t.Fatalf("User login fell back to colliding vault: %d", result.Code)
	}
	if result := send("POST", "/login", url.Values{"username": {"production"}, "password": {"vault-owner-password"}}.Encode(), csrfCookie, csrfToken); result.Code != http.StatusUnauthorized {
		t.Fatalf("Legacy vault login was accepted: %d", result.Code)
	}
	if result := send("GET", "/vaults", "", csrfCookie, ""); result.Code != http.StatusSeeOther {
		t.Fatalf("Unauthenticated vault listing: %d", result.Code)
	}

	login := send("POST", "/login", credentials, csrfCookie, csrfToken)
	if login.Code != http.StatusNoContent {
		t.Fatalf("Login: %d, %s", login.Code, login.Body.String())
	}
	sessionCookie := login.Header().Get("Set-Cookie")
	if sessionCookie == "" || strings.Contains(sessionCookie, userPassword) {
		t.Fatal("Missing or unsafe user session cookie")
	}
	if result := send("GET", "/user-login", "", sessionCookie, ""); result.Code != http.StatusNotFound {
		t.Fatalf("Old user login route still exists: %d", result.Code)
	}
	renewal := send("GET", "/vaults", "", sessionCookie, "")
	if renewal.Header().Get("Set-Cookie") == "" {
		t.Fatal("Authenticated activity did not renew the session cookie")
	}
	sessionCookie = renewal.Header().Get("Set-Cookie")
	if result := send("GET", "/", "", sessionCookie, ""); result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/vaults" {
		t.Fatalf("Logged-in user was not redirected to vaults: %d", result.Code)
	}
	secondLogin := send("POST", "/login", url.Values{"username": {"bob"}, "password": {userPassword}}.Encode(), csrfCookie, csrfToken)
	if secondLogin.Code != http.StatusNoContent {
		t.Fatalf("Second login: %d", secondLogin.Code)
	}
	secondCookie := secondLogin.Header().Get("Set-Cookie")
	if result := send("GET", "/vaults", "", sessionCookie, ""); result.Code != http.StatusSeeOther {
		t.Fatalf("Old session survived second login: %d", result.Code)
	}
	if result := send("GET", "/vaults", "", secondCookie, ""); result.Code != http.StatusOK {
		t.Fatalf("New session rejected: %d", result.Code)
	}
	sessionCookie = secondCookie
	newCSRF := secondLogin.Header().Get("X-Csrf-Token")
	if newCSRF == "" || newCSRF == csrfToken {
		t.Fatal("Missing rotated token")
	}
	if result := send("POST", "/logout", "", sessionCookie, csrfToken); result.Code != http.StatusPreconditionFailed {
		t.Fatal("Old CSRF accepted after login")
	}
	if result := send("POST", "/logout", "", sessionCookie, ""); result.Code != http.StatusPreconditionFailed {
		t.Fatalf("Logout without CSRF: %d", result.Code)
	}
	logout := send("POST", "/logout", "", sessionCookie, newCSRF)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("Logout: %d", logout.Code)
	}
	if result := send("GET", "/vaults", "", sessionCookie, ""); result.Code != http.StatusSeeOther {
		t.Fatalf("User session remained valid after logout: %d", result.Code)
	}
}

func TestLoginPageRedirect(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	csrfCookie, csrfToken := fixture.csrf()
	cookie := fixture.login(csrfCookie, csrfToken)
	for _, sessionCookie := range []string{"", cookie} {
		req := httptest.NewRequest("GET", "/login", nil)
		if sessionCookie != "" {
			req.Header.Set("Cookie", sessionCookie)
		}
		result := httptest.NewRecorder()
		fixture.router.ServeHTTP(result, req)
		if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/" {
			t.Fatalf("GET /login returned %d, Location %q", result.Code, result.Header().Get("Location"))
		}
	}
	if result := fixture.send("GET", "/session/status", "", cookie, ""); result.Code != http.StatusNoContent {
		t.Fatalf("GET /login invalidated the existing session: %d", result.Code)
	}
}

func TestLoginAcceptsOnlyBoundedFormCredentials(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	csrfCookie, csrfToken := fixture.csrf()
	password := strings.Repeat("ä", 500) + ":+ &=% password"
	if err := user.Register(fixture.usersDirectory, "special", []byte(password)); err != nil {
		t.Fatal(err)
	}
	credentials := url.Values{"username": {"special"}, "password": {password}}.Encode()
	for _, tc := range []struct {
		name, target, body, contentType, header string
	}{
		{"header only", "/login", "", "", base64.StdEncoding.EncodeToString([]byte("special:" + password))},
		{"query only", "/login?" + credentials, "", "", ""},
		{"missing password", "/login", "username=special", "application/x-www-form-urlencoded", ""},
		{"empty username", "/login", "username=&password=some-password", "application/x-www-form-urlencoded", ""},
		{"duplicate username", "/login", credentials + "&username=special", "application/x-www-form-urlencoded", ""},
		{"duplicate password", "/login", credentials + "&password=other", "application/x-www-form-urlencoded", ""},
		{"malformed form", "/login", "username=special&password=%ZZ", "application/x-www-form-urlencoded", ""},
		{"oversized body", "/login", credentials + "&padding=" + strings.Repeat("x", 4096), "application/x-www-form-urlencoded", ""},
		{"oversized password", "/login", "username=special&password=" + strings.Repeat("x", 1025), "application/x-www-form-urlencoded", ""},
		{"wrong content type", "/login", credentials, "text/plain", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", tc.target, strings.NewReader(tc.body))
			req.Header.Set("Cookie", csrfCookie)
			req.Header.Set("X-Csrf-Token", csrfToken)
			req.Header.Set("X-Tab-Token", fixture.tabToken)
			req.Header.Set("Content-Type", tc.contentType)
			req.Header.Set("X-Credentials", tc.header)
			if tc.name == "oversized body" {
				req.ContentLength = -1
			}
			res := httptest.NewRecorder()
			fixture.router.ServeHTTP(res, req)
			if res.Code != http.StatusUnauthorized {
				t.Fatalf("Invalid credentials accepted: %d", res.Code)
			}
		})
	}
	res := fixture.send("POST", "/login", credentials, csrfCookie, csrfToken)
	if res.Code != http.StatusNoContent {
		t.Fatalf("Valid form credentials rejected: %d", res.Code)
	}
}

// The stalled body is released by the test rather than by a transport timeout;
// this independently verifies that body readers hold no authentication slots.
type stalledLoginBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *stalledLoginBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.EOF
}
func (b *stalledLoginBody) Close() error { return nil }

func TestStalledLoginBodiesDoNotReserveAuthenticationCapacity(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	cookie, csrf := fixture.csrf()
	release := make(chan struct{})
	var wg sync.WaitGroup
	defer func() { close(release); wg.Wait() }()
	for i := 0; i < 4; i++ {
		body := &stalledLoginBody{started: make(chan struct{}), release: release}
		req := httptest.NewRequest("POST", "/login", body)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		req.Header.Set("X-Csrf-Token", csrf)
		req.Header.Set("X-Tab-Token", fixture.tabToken)
		wg.Add(1)
		go func() { defer wg.Done(); fixture.router.ServeHTTP(httptest.NewRecorder(), req) }()
		select {
		case <-body.started:
		case <-time.After(5 * time.Second):
			t.Fatal("Stalled body was not read")
		}
	}
	credentials := url.Values{"username": {"bob"}, "password": {fixture.userPassword}}.Encode()
	if res := fixture.send("POST", "/login", credentials, cookie, csrf); res.Code != http.StatusNoContent {
		t.Fatalf("Stalled bodies blocked login: %d", res.Code)
	}
}

func TestMissingAndExistingAccountsHaveSameLoginError(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	cookie, csrf := fixture.csrf()
	usernameField := regexp.MustCompile(`<input id="username"[^>]*>`)
	passwordField := regexp.MustCompile(`<input id="password"[^>]*>`)
	initial := fixture.send("GET", "/", "", "", "")
	if field := usernameField.FindString(initial.Body.String()); !strings.Contains(field, `value="" autofocus`) {
		t.Fatalf("Fresh login must focus an empty username field: %s", field)
	}
	if field := passwordField.FindString(initial.Body.String()); field == "" || strings.Contains(field, "autofocus") || strings.Contains(field, "value=") {
		t.Fatalf("Unexpected fresh password field: %s", field)
	}

	var previous string
	for _, username := range []string{"BoB", "missing-account", `"><script>alert(1)</script>`} {
		const password = "wrong-password-not-to-be-reflected"
		result := fixture.send("POST", "/login", url.Values{"username": {username}, "password": {password}}.Encode(), cookie, csrf)
		body := result.Body.String()
		if strings.Contains(body, `id="logout"`) || strings.Contains(body, `class="nav-account"`) {
			t.Fatal("Failed login rendered authenticated navigation")
		}
		if result.Code != http.StatusUnauthorized || !strings.Contains(body, "Invalid username or password") {
			t.Fatalf("Invalid credentials returned %d", result.Code)
		}
		field := usernameField.FindString(body)
		value := `value="` + html.EscapeString(username) + `"`
		if !strings.Contains(field, value) || strings.Contains(field, "autofocus") {
			t.Fatalf("Username not safely preserved: %s", field)
		}
		if field := passwordField.FindString(body); !strings.Contains(field, "autofocus") || strings.Contains(field, "value=") || strings.Contains(body, password) {
			t.Fatal("Retry must focus an empty password field without reflecting the submitted password")
		}
		// Only the caller's own input may differ, never account existence.
		normalized := strings.Replace(body, value, `value=""`, 1)
		if previous != "" && normalized != previous {
			t.Fatal("Account existence changes login response")
		}
		previous = normalized
	}
	if result := fixture.send("POST", "/login", url.Values{"username": {"BoB"}, "password": {fixture.userPassword}}.Encode(), cookie, csrf); result.Code != http.StatusNoContent {
		t.Fatalf("Corrected password rejected: %d", result.Code)
	}
}
