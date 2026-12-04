package router

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmo/secrets/storage"
	"github.com/jarmo/secrets/user"
)

func TestPasswordLoginAndFirstVaultOpenMigrateLegacyRecords(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	for name, destination := range map[string]string{"bob.json": filepath.Join(fixture.usersDirectory, "bob.json"), "personal.json": fixture.productionPath} {
		data, err := os.ReadFile(filepath.Join("testdata", "pq-legacy", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(destination, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fixture.userPassword = "bob-legacy-password"
	old, err := user.Load(fixture.usersDirectory, "bob")
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := old.Unlock([]byte(fixture.userPassword))
	if err != nil {
		t.Fatal(err)
	}
	csrfCookie, csrfToken := fixture.csrf()
	cookie := fixture.login(csrfCookie, csrfToken)
	account, err := user.Load(fixture.usersDirectory, "bob")
	if err != nil || account.Version != 2 {
		t.Fatalf("Account not upgraded: %v", err)
	}
	if version, err := storage.VaultFormat(fixture.productionPath); err != nil || version != 2 {
		t.Fatalf("Login should not decrypt vault contents: %d %v", version, err)
	}
	page := fixture.send(http.MethodGet, "/vaults/production", "", cookie, "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "fixture-secret") {
		t.Fatalf("Open failed: %d", page.Code)
	}
	if version, err := storage.VaultFormat(fixture.productionPath); err != nil || version != 3 {
		t.Fatalf("Vault not upgraded: %d %v", version, err)
	}
	if _, err := storage.ReadForUser(fixture.productionPath, oldKey); err == nil {
		t.Fatal("Old key opened migrated vault")
	}
}
