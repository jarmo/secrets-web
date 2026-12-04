package router

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyAccountAndVaultRejectedWithoutMigration(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	accountPath := filepath.Join(fixture.usersDirectory, "bob.json")
	hybrid, err := os.ReadFile(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := os.ReadFile(filepath.Join("testdata", "pq-legacy", "bob.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(accountPath, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	csrfCookie, csrfToken := fixture.csrf()
	form := url.Values{"username": {"bob"}, "password": {"bob-legacy-password"}}.Encode()
	if res := fixture.send(http.MethodPost, "/login", form, csrfCookie, csrfToken); res.Code != http.StatusUnauthorized {
		t.Fatalf("Legacy account authenticated: %d", res.Code)
	}
	if after, err := os.ReadFile(accountPath); err != nil || !bytes.Equal(legacy, after) {
		t.Fatal("Legacy account changed", err)
	}
	if err := os.WriteFile(accountPath, hybrid, 0600); err != nil {
		t.Fatal(err)
	}
	csrfCookie, csrfToken = fixture.csrf()
	cookie, csrfToken := fixture.loginWithCSRF(csrfCookie, csrfToken)
	data, err := os.ReadFile(filepath.Join("testdata", "pq-legacy", "personal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.productionPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	listing := fixture.send(http.MethodGet, "/vaults", "", cookie, "")
	if listing.Code != http.StatusSeeOther || listing.Header().Get("Location") != "/vaults/development" {
		t.Fatalf("Expected redirect to the only accessible hybrid vault: %d, Location %q", listing.Code, listing.Header().Get("Location"))
	}
	if status := fixture.send(http.MethodGet, "/session/status?vault=production", "", cookie, ""); status.Code != http.StatusForbidden {
		t.Fatalf("Legacy vault status: %d", status.Code)
	}
	if page := fixture.send(http.MethodGet, "/vaults/production", "", cookie, ""); page.Code != http.StatusNotFound {
		t.Fatalf("Legacy vault opened: %d", page.Code)
	}
	if write := fixture.send(http.MethodPost, "/vaults/production", "name=new&value=new", cookie, csrfToken); write.Code != http.StatusNotFound {
		t.Fatalf("Legacy vault writable: %d", write.Code)
	}
	if after, err := os.ReadFile(fixture.productionPath); err != nil || !bytes.Equal(data, after) {
		t.Fatal("Legacy vault changed", err)
	}
	if page := fixture.send(http.MethodGet, "/vaults/development", "", cookie, ""); page.Code != http.StatusOK {
		t.Fatalf("Hybrid vault inaccessible: %d", page.Code)
	}
}
