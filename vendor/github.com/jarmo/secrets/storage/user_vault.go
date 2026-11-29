package storage

import (
	"encoding/json"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

func InitializeForUser(path string, identity crypto.Identity) error {
	shared, err := crypto.EncryptSharedForIdentity(identity, nil)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(shared, "", "  ")
	if err != nil {
		return err
	}
	return initializeVaultFile(path, data)
}

// InitializeForUsername creates a vault for an active account using its public
// identity. The owner's password is not required.
func InitializeForUsername(path, usersDirectory, username string) error {
	record, err := user.Load(usersDirectory, username)
	if err != nil {
		return err
	}
	return InitializeForUser(path, record.Identity)
}
