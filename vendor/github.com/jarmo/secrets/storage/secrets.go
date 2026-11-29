package storage

import (
	"crypto/ecdh"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/secret"
	"github.com/jarmo/secrets/vault"
	"github.com/satori/go.uuid"
)

// AddSecret adds a secret to the latest vault contents under the writer lock.
func AddSecret(path string, privateKey *ecdh.PrivateKey, name, value string) (secret.Secret, error) {
	return mutateSecrets(path, privateKey, func(secrets []secret.Secret) (secret.Secret, []secret.Secret, error) {
		added, updated := vault.Add(secrets, name, value)
		return added, updated, nil
	})
}

// EditSecret edits a secret in the latest vault contents under the writer lock.
func EditSecret(path string, privateKey *ecdh.PrivateKey, id uuid.UUID, name, value string) (secret.Secret, error) {
	return mutateSecrets(path, privateKey, func(secrets []secret.Secret) (secret.Secret, []secret.Secret, error) {
		edited, updated, err := vault.Edit(secrets, id, name, value)
		if err != nil {
			return secret.Secret{}, nil, err
		}
		return *edited, updated, nil
	})
}

// DeleteSecret deletes a secret from the latest vault contents under the writer lock.
func DeleteSecret(path string, privateKey *ecdh.PrivateKey, id uuid.UUID) (secret.Secret, error) {
	return mutateSecrets(path, privateKey, func(secrets []secret.Secret) (secret.Secret, []secret.Secret, error) {
		deleted, updated, err := vault.Delete(secrets, id)
		if err != nil {
			return secret.Secret{}, nil, err
		}
		return *deleted, updated, nil
	})
}

func mutateSecrets(path string, privateKey *ecdh.PrivateKey, mutate func([]secret.Secret) (secret.Secret, []secret.Secret, error)) (secret.Secret, error) {
	var result secret.Secret
	err := updateVault(path, func(shared crypto.Shared) (crypto.Shared, error) {
		return crypto.UpdateSharedForUser(privateKey, shared, func(secrets []secret.Secret) ([]secret.Secret, error) {
			changed, updated, err := mutate(secrets)
			result = changed
			return updated, err
		})
	})
	if err != nil {
		return secret.Secret{}, err
	}
	return result, nil
}
