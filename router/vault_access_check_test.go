package router

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jarmo/secrets/crypto"
)

func TestVaultListingAndStatusDoNotDecryptSecretContents(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	csrfCookie, csrfToken := fixture.csrf()
	cookie := fixture.login(csrfCookie, csrfToken)

	data, err := os.ReadFile(fixture.productionPath)
	if err != nil {
		t.Fatal(err)
	}
	var vault crypto.Shared
	if err := json.Unmarshal(data, &vault); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(vault.Data)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	vault.Data = base64.StdEncoding.EncodeToString(ciphertext)
	modified, err := json.Marshal(vault)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.productionPath, modified, 0600); err != nil {
		t.Fatal(err)
	}

	listing := fixture.send("GET", "/vaults", "", cookie, "")
	if listing.Code != http.StatusOK || !strings.Contains(listing.Body.String(), `href="/vaults/production"`) {
		t.Fatalf("Vault listing unnecessarily decrypted contents: %d", listing.Code)
	}
	status := fixture.send("GET", "/session/status?vault=production", "", cookie, "")
	if status.Code != http.StatusNoContent || status.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Status should only verify membership: %d, cookie %q", status.Code, status.Header().Get("Set-Cookie"))
	}
	opened := fixture.send("GET", "/vaults/production", "", cookie, "")
	if opened.Code != http.StatusNotFound {
		t.Fatalf("Opening a vault must still authenticate its contents: %d", opened.Code)
	}
}

func TestLegacyVaultsAreNotAccessibleThroughWeb(t *testing.T) {
	fixture := newUserWebTestFixture(t)
	csrfCookie, csrfToken := fixture.csrf()
	cookie, csrfToken := fixture.loginWithCSRF(csrfCookie, csrfToken)
	data, err := os.ReadFile(fixture.productionPath)
	if err != nil {
		t.Fatal(err)
	}
	var vault struct {
		Version     int
		Data, Nonce string
		Users       []struct {
			Name       string
			VaultKey   string
			PublicKey  string
			PrivateKey crypto.Encrypted
		}
	}
	if err := json.Unmarshal(data, &vault); err != nil {
		t.Fatal(err)
	}
	vault.Users[0].PublicKey = fixture.bob.Identity.PublicKey
	vault.Users[0].PrivateKey = fixture.bob.Identity.PrivateKey
	mixed, err := json.Marshal(vault)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.productionPath, mixed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.developmentPath, []byte(`{"Data":"old","Nonce":"old","Salt":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	listing := fixture.send("GET", "/vaults", "", cookie, "")
	if listing.Code != http.StatusOK || !strings.Contains(listing.Body.String(), "No vaults available yet") {
		t.Fatalf("Legacy vaults appeared in navigation: %d", listing.Code)
	}
	for _, vaultName := range []string{"production", "development"} {
		if status := fixture.send("GET", "/session/status?vault="+vaultName, "", cookie, ""); status.Code != http.StatusForbidden {
			t.Fatalf("Legacy vault status %s: %d", vaultName, status.Code)
		}
		if page := fixture.send("GET", "/vaults/"+vaultName, "", cookie, ""); page.Code != http.StatusNotFound {
			t.Fatalf("Legacy vault opened %s: %d", vaultName, page.Code)
		}
		if write := fixture.send("POST", "/vaults/"+vaultName, "name=new&value=new", cookie, csrfToken); write.Code != http.StatusNotFound {
			t.Fatalf("Legacy vault was writable %s: %d", vaultName, write.Code)
		}
	}
}
