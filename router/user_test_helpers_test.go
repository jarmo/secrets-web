package router

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/storage"
)

type userWebTestFixture struct {
	t               *testing.T
	router          http.Handler
	userPassword  string
	tabToken        string
	bob             user.User
	usersDirectory  string
	productionPath  string
	developmentPath string
	otherPath       string
	ownerKey        *crypto.IdentityPrivateKey
}

func newUserWebTestFixture(t *testing.T) *userWebTestFixture {
	t.Helper()
	directory := t.TempDir()
	usersDirectory := filepath.Join(directory, "users")
	if err := os.Mkdir(usersDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	userPassword := "user private password 123"
	if err := user.Register(usersDirectory, "bob", []byte(userPassword)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := user.CreatePending(usersDirectory, "pending"); err != nil {
		t.Fatal(err)
	}
	bob, err := user.Load(usersDirectory, "bob")
	if err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(directory, "config.json")
	vaultsDirectory := filepath.Join(directory, "vaults")
	if err := os.Mkdir(vaultsDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	configuration, err := json.Marshal(map[string]string{"VaultsDir": vaultsDirectory, "UsersDir": usersDirectory})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, configuration, 0600); err != nil {
		t.Fatal(err)
	}
	productionPath := filepath.Join(vaultsDirectory, "production.json")
	developmentPath := filepath.Join(vaultsDirectory, "development.json")
	otherPath := filepath.Join(vaultsDirectory, "private.json")
	bobKey, err := bob.Unlock([]byte(userPassword))
	if err != nil {
		t.Fatal(err)
	}
	if err := user.Register(usersDirectory, "other", []byte("other-private-password")); err != nil {
		t.Fatal(err)
	}
	other, err := user.Load(usersDirectory, "other")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := other.Unlock([]byte("other-private-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, vaultPath := range []string{productionPath, developmentPath} {
		if err := storage.InitializeForUser(vaultPath, other.Identity); err != nil {
			t.Fatal(err)
		}
		if err := storage.AssociateUserForUser(vaultPath, otherKey, bob.Identity); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.WriteForUser(productionPath, bobKey, []secret.Secret{secret.New("API token", "private value")}); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteForUser(developmentPath, bobKey, []secret.Secret{secret.New("Staging token", "another private value")}); err != nil {
		t.Fatal(err)
	}
	if err := storage.InitializeForUser(otherPath, other.Identity); err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteForUser(otherPath, otherKey, []secret.Secret{secret.New("Unshared secret", "not for Bob")}); err != nil {
		t.Fatal(err)
	}
	conflictingVaultPath := filepath.Join(vaultsDirectory, "bob.json")
	if err := storage.InitializeForUser(conflictingVaultPath, other.Identity); err != nil {
		t.Fatal(err)
	}

	return &userWebTestFixture{
		t:               t,
		router:          Create(configPath, usersDirectory, "", false),
		userPassword:  userPassword,
		tabToken:      base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7a}, 32)),
		bob:             bob,
		usersDirectory:  usersDirectory,
		productionPath:  productionPath,
		developmentPath: developmentPath,
		otherPath:       otherPath,
		ownerKey:        otherKey,
	}
}

func (fixture *userWebTestFixture) send(method, target, body, cookie, csrf string) *httptest.ResponseRecorder {
	fixture.t.Helper()
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}
	if csrf != "" {
		request.Header.Set("X-Csrf-Token", csrf)
	}
	if cookie != "" || target == "/login" {
		request.Header.Set("X-Tab-Token", fixture.tabToken)
	}
	response := httptest.NewRecorder()
	fixture.router.ServeHTTP(response, request)
	return response
}

func (fixture *userWebTestFixture) csrf() (string, string) {
	fixture.t.Helper()
	initial := fixture.send("GET", "/", "", "", "")
	if initial.Code != http.StatusUnauthorized {
		fixture.t.Fatalf("Login form: %d", initial.Code)
	}
	csrf := regexp.MustCompile(`name="x-csrf-token" content="([^"]+)"`).FindStringSubmatch(initial.Body.String())
	if len(csrf) != 2 {
		fixture.t.Fatal("Missing CSRF token")
	}
	return initial.Header().Get("Set-Cookie"), html.UnescapeString(csrf[1])
}

func (fixture *userWebTestFixture) login(csrfCookie, csrfToken string) string {
	cookie, _ := fixture.loginWithCSRF(csrfCookie, csrfToken)
	return cookie
}

func (fixture *userWebTestFixture) loginWithCSRF(csrfCookie, csrfToken string) (string, string) {
	fixture.t.Helper()
	credentials := url.Values{"username": {"bob"}, "password": {fixture.userPassword}}.Encode()
	response := fixture.send("POST", "/login", credentials, csrfCookie, csrfToken)
	if response.Code != http.StatusNoContent {
		fixture.t.Fatalf("Login: %d, %s", response.Code, response.Body.String())
	}
	sessionCookie := response.Header().Get("Set-Cookie")
	if sessionCookie == "" || strings.Contains(sessionCookie, fixture.userPassword) {
		fixture.t.Fatal("Missing or unsafe user session cookie")
	}
	newToken := response.Header().Get("X-Csrf-Token")
	if newToken == "" || newToken == csrfToken { fixture.t.Fatal("Login did not rotate CSRF token") }
	return sessionCookie, newToken
}
