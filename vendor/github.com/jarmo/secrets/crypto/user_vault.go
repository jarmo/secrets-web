package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"

	"github.com/jarmo/secrets/secret"
)

func EncryptSharedForIdentity(identity Identity, secrets []secret.Secret) (Shared, error) {
	if err := ValidateIdentity(identity); err != nil {
		return Shared{}, err
	}
	publicBytes, _ := base64.StdEncoding.DecodeString(identity.PublicKey)
	publicKey, err := ecdh.X25519().NewPublicKey(publicBytes)
	if err != nil {
		return Shared{}, err
	}
	vaultKey := new([32]byte)
	if _, err := rand.Read(vaultKey[:]); err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	wrapped, err := wrapSharedKey(publicKey, vaultKey)
	if err != nil {
		return Shared{}, err
	}
	data, nonce, err := encryptSharedData(vaultKey, secrets)
	if err != nil {
		return Shared{}, err
	}
	return Shared{Version: 2, Data: data, Nonce: nonce, Users: []SharedUser{{Name: identityUserName(vaultKey, publicKey), VaultKey: wrapped}}}, nil
}
