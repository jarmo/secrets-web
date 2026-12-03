package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

type NamedIdentity struct {
	Username string
	Identity Identity
}

type VaultUser struct {
	Name string
}

type vaultRecipient struct {
	name      string
	publicKey *ecdh.PublicKey
}

func ListSharedUsersForUser(privateKey *ecdh.PrivateKey, shared Shared, identities []NamedIdentity) ([]VaultUser, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return nil, err
	}
	defer wipeShared(vaultKey[:])
	return listSharedUsers(&vaultKey, shared, identities)
}

func listSharedUsers(vaultKey *[32]byte, shared Shared, identities []NamedIdentity) ([]VaultUser, error) {
	if _, err := decryptSharedData(vaultKey, shared); err != nil {
		return nil, err
	}
	recipients, unknown, err := resolveVaultRecipients(vaultKey, shared, identities)
	if err != nil {
		return nil, err
	}
	if unknown != 0 {
		return nil, unresolvedRecipientsError(unknown)
	}
	users := make([]VaultUser, 0, len(recipients))
	for _, recipient := range recipients {
		users = append(users, VaultUser{Name: recipient.name})
	}
	return users, nil
}

func RemoveSharedIdentityForUser(privateKey *ecdh.PrivateKey, shared Shared, username string, identities []NamedIdentity) (Shared, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	updated, _, err := removeSharedIdentity(&vaultKey, shared, username, identities, nil)
	return updated, err
}

// RemoveSharedIdentityAndUnknownForUser explicitly drops unresolved recipients
// while rotating the vault key. An empty username removes only unknown recipients.
// A nonempty username must identify a known recipient; unknown names cannot be
// inferred from opaque recipient identifiers.
func RemoveSharedIdentityAndUnknownForUser(privateKey *ecdh.PrivateKey, shared Shared, username string, identities []NamedIdentity) (Shared, int, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, 0, err
	}
	defer wipeShared(vaultKey[:])
	return removeSharedIdentity(&vaultKey, shared, username, identities, privateKey.PublicKey())
}

// A non-nil actingPublicKey opts in to unknown-recipient recovery.
func removeSharedIdentity(vaultKey *[32]byte, shared Shared, username string, identities []NamedIdentity, actingPublicKey *ecdh.PublicKey) (Shared, int, error) {
	recipients, unknown, err := resolveVaultRecipients(vaultKey, shared, identities)
	if err != nil {
		return Shared{}, 0, err
	}
	removeUnknown := actingPublicKey != nil
	if unknown != 0 && !removeUnknown {
		return Shared{}, 0, unresolvedRecipientsError(unknown)
	}
	if removeUnknown {
		// Never implicitly drop the acting identity, even if its account vanished
		// after authentication. An explicit self-removal remains possible.
		actingResolved := false
		for _, recipient := range recipients {
			if actingPublicKey.Equal(recipient.publicKey) {
				actingResolved = true
				break
			}
		}
		if !actingResolved {
			return Shared{}, 0, errors.New("Cannot resolve acting vault user; no changes were made")
		}
	}
	remaining := make([]vaultRecipient, 0, len(recipients))
	found := username == "" && removeUnknown
	for _, recipient := range recipients {
		if recipient.name == username {
			found = true
			continue
		}
		remaining = append(remaining, recipient)
	}
	if !found {
		return Shared{}, 0, errors.New("User does not have access to this vault")
	}
	if username == "" && unknown == 0 {
		return Shared{}, 0, errors.New("No unresolved vault users; no changes were made")
	}
	updated, err := rotateSharedRecipients(vaultKey, shared, remaining)
	if err != nil {
		return Shared{}, 0, err
	}
	return updated, unknown, nil
}

func unresolvedRecipientsError(count int) error {
	return fmt.Errorf("Cannot resolve all vault users (%d unknown); no changes were made. Restore missing account records or explicitly remove unknown recipients", count)
}

func rotateSharedRecipients(vaultKey *[32]byte, shared Shared, recipients []vaultRecipient) (Shared, error) {
	if len(recipients) == 0 {
		return Shared{}, errors.New("Cannot remove the last vault user")
	}
	secrets, err := decryptSharedData(vaultKey, shared)
	if err != nil {
		return Shared{}, err
	}
	newVaultKey := new([32]byte)
	if _, err := rand.Read(newVaultKey[:]); err != nil {
		return Shared{}, err
	}
	defer wipeShared(newVaultKey[:])
	updated := Shared{Version: shared.Version}
	for _, recipient := range recipients {
		wrapped, err := wrapSharedKey(recipient.publicKey, newVaultKey)
		if err != nil {
			return Shared{}, err
		}
		updated.Users = append(updated.Users, SharedUser{Name: identityUserName(newVaultKey, recipient.publicKey), VaultKey: wrapped})
	}
	updated.Data, updated.Nonce, err = encryptSharedData(newVaultKey, secrets)
	if err != nil {
		return Shared{}, err
	}
	return updated, nil
}

func resolveVaultRecipients(vaultKey *[32]byte, shared Shared, identities []NamedIdentity) ([]vaultRecipient, int, error) {
	known := make(map[string]vaultRecipient, len(identities))
	memberIDs := make(map[string]bool, len(shared.Users))
	for _, entry := range shared.Users {
		memberIDs[entry.Name] = true
	}
	for _, identity := range identities {
		if err := ValidateIdentity(identity.Identity); err != nil {
			return nil, 0, err
		}
		publicBytes, _ := base64.StdEncoding.DecodeString(identity.Identity.PublicKey)
		publicKey, err := ecdh.X25519().NewPublicKey(publicBytes)
		if err != nil {
			return nil, 0, err
		}
		identifier := identityUserName(vaultKey, publicKey)
		if !memberIDs[identifier] {
			continue
		}
		if _, exists := known[identifier]; exists {
			return nil, 0, errors.New("Multiple accounts share the same cryptographic identity")
		}
		known[identifier] = vaultRecipient{name: identity.Username, publicKey: publicKey}
	}

	recipients := make([]vaultRecipient, 0, len(shared.Users))
	unknown := 0
	for _, user := range shared.Users {
		identity, found := known[user.Name]
		if !found {
			unknown++
			continue
		}
		recipients = append(recipients, identity)
	}
	return recipients, unknown, nil
}
