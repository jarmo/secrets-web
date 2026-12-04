package crypto

import (
	"crypto/rand"
	"errors"

	"github.com/jarmo/secrets/secret"
)

func EncryptSharedForIdentity(identity Identity, secrets []secret.Secret) (Shared, error) {
	if err := ValidateIdentity(identity); err != nil {
		return Shared{}, err
	}
	publicKey, err := identity.ParsePublicKey()
	if err != nil {
		return Shared{}, err
	}
	vaultKey := new([32]byte)
	if _, err := rand.Read(vaultKey[:]); err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	if !publicKey.Hybrid() {
		return Shared{}, errors.New("Vault owner must upgrade their account with their password before initializing a post-quantum vault")
	}
	const version = 3
	wrapped, err := wrapIdentityKey(publicKey, vaultKey, version)
	if err != nil {
		return Shared{}, err
	}
	data, nonce, err := encryptSharedData(vaultKey, secrets)
	if err != nil {
		return Shared{}, err
	}
	return Shared{Version: version, Data: data, Nonce: nonce, Users: []SharedUser{{Name: identityUserName(vaultKey, publicKey, version), VaultKey: wrapped}}}, nil
}
