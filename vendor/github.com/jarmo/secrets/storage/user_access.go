package storage

import (
	"crypto/ecdh"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

// AssociateUsername grants an active account access using its public identity.
// The acting key must already have access; the target's password is not needed.
func AssociateUsername(vaultPath string, privateKey *ecdh.PrivateKey, usersDirectory, username string) error {
	record, err := user.Load(usersDirectory, username)
	if err != nil {
		return err
	}
	return AssociateUserForUser(vaultPath, privateKey, record.Identity)
}

func ListUsersForUser(vaultPath, usersDirectory string, privateKey *ecdh.PrivateKey) ([]crypto.VaultUser, error) {
	shared, err := loadUserVault(vaultPath)
	if err != nil {
		return nil, err
	}
	identities, err := loadNamedIdentities(usersDirectory)
	if err != nil {
		return nil, err
	}
	return crypto.ListSharedUsersForUser(privateKey, shared, identities)
}

func RemoveUserForUser(vaultPath, usersDirectory, username string, privateKey *ecdh.PrivateKey) error {
	return updateVault(vaultPath, func(shared crypto.Shared) (crypto.Shared, error) {
		identities, err := loadNamedIdentities(usersDirectory)
		if err != nil {
			return crypto.Shared{}, err
		}
		return crypto.RemoveSharedIdentityForUser(privateKey, shared, username, identities)
	})
}

func loadNamedIdentities(directory string) ([]crypto.NamedIdentity, error) {
	accounts, err := user.LoadAll(directory)
	if err != nil {
		return nil, err
	}
	identities := make([]crypto.NamedIdentity, 0, len(accounts))
	for _, account := range accounts {
		identities = append(identities, crypto.NamedIdentity{Username: account.Username, Identity: account.Identity})
	}
	return identities, nil
}
