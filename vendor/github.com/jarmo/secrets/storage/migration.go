package storage

import "github.com/jarmo/secrets/crypto"

// VaultFormat reports a structurally valid on-disk vault version. Without a
// user's key it cannot authenticate the contents or verify actual access.
func VaultFormat(path string) (int, error) {
	shared, err := loadUserVault(path)
	if err != nil {
		return 0, err
	}
	if err := crypto.ValidateShared(shared); err != nil {
		return 0, err
	}
	return shared.Version, nil
}

// MigrateVault rotates an eligible v2 vault atomically under its existing
// writer lock. No write is performed for blocked or already migrated vaults.
// A caller must be an authenticated vault member; unknown recipients are never
// implicitly removed. Existing v3 vaults are authenticated without rewriting.
func MigrateVault(path, usersDirectory string, key *crypto.IdentityPrivateKey) (crypto.MigrationResult, error) {
	var result crypto.MigrationResult
	if _, err := inspectVaultFile(path); err != nil {
		return result, err
	}
	fileLock, err := lock(path)
	if err != nil {
		return result, err
	}
	defer fileLock.Unlock()
	shared, err := loadUserVault(path)
	if err != nil {
		return result, err
	}
	var identities []crypto.NamedIdentity
	if shared.Version == 2 {
		identities, _, err = loadNamedIdentities(usersDirectory)
		if err != nil {
			return result, err
		}
	}
	updated, result, err := crypto.MigrateShared(key, shared, identities)
	if err != nil {
		return result, err
	}
	if result.Migrated {
		if err := saveVault(path, updated); err != nil {
			return crypto.MigrationResult{Version: 2}, err
		}
	}
	return result, nil
}

// MigrateVaultIfLegacy is the opportunistic path for authenticated clients.
// Avoid taking a writer lock or scanning accounts for already-hybrid vaults.
// The migration itself re-reads under lock; the caller must still check access.
func MigrateVaultIfLegacy(path, usersDirectory string, key *crypto.IdentityPrivateKey) error {
	if !key.Hybrid() {
		return nil
	}
	shared, err := loadUserVault(path)
	if err != nil {
		return err
	}
	if shared.Version != 2 {
		return nil
	}
	_, err = MigrateVault(path, usersDirectory, key)
	return err
}
