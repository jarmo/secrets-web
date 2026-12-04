package crypto

import "errors"

// MigrationResult describes an authenticated vault migration attempt. A v2
// vault stays untouched unless every original recipient is resolved and has a
// hybrid identity. Unknown recipients are never removed by migration.
type MigrationResult struct {
	Version           int
	Migrated          bool
	WaitingFor        []string
	UnknownRecipients int
}

// MigrateShared authenticates the old envelope and rotates its data key when
// all recipients are ready. The caller must serialize read/write operations.
func MigrateShared(key *IdentityPrivateKey, shared Shared, identities []NamedIdentity) (Shared, MigrationResult, error) {
	result := MigrationResult{Version: shared.Version}
	vaultKey, err := unlockIdentity(key, shared)
	if err != nil {
		return Shared{}, result, err
	}
	defer wipeShared(vaultKey[:])
	// Authenticate data even if migration is blocked; do not report corrupt vaults
	// as merely waiting for another account.
	if _, err := decryptSharedData(&vaultKey, shared); err != nil {
		return Shared{}, result, err
	}
	if shared.Version == 3 {
		return shared, result, nil
	}
	recipients, unknown, err := resolveVaultRecipients(&vaultKey, shared, identities)
	if err != nil {
		return Shared{}, result, err
	}
	result.UnknownRecipients = unknown
	actingMatches := false
	for _, recipient := range recipients {
		if !recipient.publicKey.Hybrid() {
			result.WaitingFor = append(result.WaitingFor, recipient.name)
		}
		if key.PublicKey().Equal(recipient.publicKey) {
			actingMatches = true
		}
	}
	if unknown != 0 || len(result.WaitingFor) != 0 || !key.Hybrid() {
		return shared, result, nil
	}
	// An outdated session or replaced account must not migrate a vault to a key
	// that the acting user cannot subsequently unlock.
	if !actingMatches {
		return Shared{}, result, errors.New("Acting account changed; authenticate again before migration")
	}
	// The old key authenticated v2 membership. Rotation computes v3 membership
	// identifiers from both public keys and uses a completely new random data key.
	shared.Version = 3
	updated, err := rotateSharedRecipients(&vaultKey, shared, recipients)
	if err != nil {
		return Shared{}, result, err
	}
	result.Version, result.Migrated = 3, true
	return updated, result, nil
}
