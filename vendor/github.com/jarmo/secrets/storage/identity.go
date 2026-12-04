package storage

import (
	"encoding/json"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
)

func AssociateUserForUser(path string, privateKey *crypto.IdentityPrivateKey, identity crypto.Identity) error {
	return updateVault(path, func(shared crypto.Shared) (crypto.Shared, error) {
		return crypto.AssociateIdentityForUser(privateKey, shared, identity)
	})
}

func CanAccessForUser(path string, privateKey *crypto.IdentityPrivateKey) error {
	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	return crypto.CanAccessSharedForUser(privateKey, shared)
}

func ReadForUser(path string, privateKey *crypto.IdentityPrivateKey) ([]secret.Secret, error) {
	shared, err := loadUserVault(path)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptSharedForUser(privateKey, shared)
}

// ReadForUserWithMigration preserves normal read access if migration is blocked
// or fails. migrationErr is separate from the authenticated read error so clients
// can report it without discarding valid plaintext. A v3 read does not scan accounts.
func ReadForUserWithMigration(path, usersDirectory string, key *crypto.IdentityPrivateKey) (secrets []secret.Secret, migrationErr, err error) {
	shared, err := loadUserVault(path)
	if err != nil {
		return nil, nil, err
	}
	secrets, err = crypto.DecryptSharedForUser(key, shared)
	if err != nil {
		return nil, nil, err
	}
	if shared.Version == 2 && key.Hybrid() {
		_, migrationErr = MigrateVault(path, usersDirectory, key)
	}
	return secrets, migrationErr, nil
}

// WriteForUser replaces all secrets. Use AddSecret, EditSecret or DeleteSecret
// for incremental changes, so a stale snapshot cannot overwrite other updates.
func WriteForUser(path string, privateKey *crypto.IdentityPrivateKey, secrets []secret.Secret) error {
	return updateVault(path, func(shared crypto.Shared) (crypto.Shared, error) {
		return crypto.ReencryptSharedForUser(privateKey, shared, secrets)
	})
}

// updateVault holds the sidecar lock from before the authoritative read until
// after the atomic replacement. Do not prompt for input inside the update.
func updateVault(path string, update func(crypto.Shared) (crypto.Shared, error)) error {
	// Inspect only metadata before locking. Reading ciphertext here could race
	// with an atomic rename by another writer; loadUserVault validates it below.
	if _, err := inspectVaultFile(path); err != nil {
		return err
	}
	fileLock, err := lock(path)
	if err != nil {
		return err
	}
	defer fileLock.Unlock()

	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	updated, err := update(shared)
	if err != nil {
		return err
	}
	return saveVault(path, updated)
}

func loadUserVault(path string) (crypto.Shared, error) {
	data, err := readVaultFile(path)
	if err != nil {
		return crypto.Shared{}, err
	}
	_, err = vaultVersion(data)
	if err != nil {
		return crypto.Shared{}, err
	}
	var shared crypto.Shared
	if err := json.Unmarshal(data, &shared); err != nil {
		return crypto.Shared{}, err
	}
	return shared, nil
}

func saveVault(path string, shared crypto.Shared) error {
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		return err
	}
	return writeVaultFile(path, data)
}
