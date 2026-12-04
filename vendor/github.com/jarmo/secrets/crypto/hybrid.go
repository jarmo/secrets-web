package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/nacl/secretbox"
)

const (
	legacyWrappedSize = 32 + 24 + 32 + secretbox.Overhead
	kemCiphertextSize = 1568
	hybridWrappedSize = legacyWrappedSize + kemCiphertextSize
	hybridHeaderSize  = 32 + kemCiphertextSize
)

func wrappedKeySize(version int) int {
	if version == 3 {
		return hybridWrappedSize
	}
	return legacyWrappedSize
}

func wrapIdentityKey(recipient *IdentityPublicKey, vaultKey *[32]byte, version int) (string, error) {
	if version == 2 {
		return wrapSharedKey(recipient.classical, vaultKey)
	}
	if version != 3 || !recipient.Hybrid() {
		return "", errors.New("Recipient must upgrade their account with their password before joining a post-quantum vault")
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	classical, err := ephemeral.ECDH(recipient.classical)
	if err != nil {
		return "", err
	}
	defer wipeShared(classical)
	quantum, ciphertext := recipient.quantum.Encapsulate()
	defer wipeShared(quantum)
	header := append(ephemeral.PublicKey().Bytes(), ciphertext...)
	key := hybridWrapKey(classical, quantum, header, recipient.Bytes())
	defer wipeShared(key[:])
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	wrapped := append(header, nonce[:]...)
	wrapped = secretbox.Seal(wrapped, vaultKey[:], &nonce, &key)
	return base64.StdEncoding.EncodeToString(wrapped), nil
}

func unwrapIdentityKey(private *IdentityPrivateKey, encoded string, version int) ([32]byte, error) {
	if version == 2 {
		return unwrapSharedKey(private.classical, encoded)
	}
	if version != 3 || !private.Hybrid() {
		return [32]byte{}, errors.New("Hybrid identity required")
	}
	wrapped, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(wrapped) != hybridWrappedSize {
		return [32]byte{}, errors.New("Invalid hybrid vault key")
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(wrapped[:32])
	if err != nil {
		return [32]byte{}, err
	}
	classical, err := private.classical.ECDH(ephemeral)
	if err != nil {
		return [32]byte{}, err
	}
	defer wipeShared(classical)
	quantum, err := private.quantum.Decapsulate(wrapped[32:hybridHeaderSize])
	if err != nil {
		return [32]byte{}, err
	}
	defer wipeShared(quantum)
	key := hybridWrapKey(classical, quantum, wrapped[:hybridHeaderSize], private.PublicKey().Bytes())
	defer wipeShared(key[:])
	var nonce [24]byte
	copy(nonce[:], wrapped[hybridHeaderSize:hybridHeaderSize+24])
	plain, ok := secretbox.Open(nil, wrapped[hybridHeaderSize+24:], &nonce, &key)
	defer wipeShared(plain)
	if !ok || len(plain) != 32 {
		return [32]byte{}, errors.New("Cannot unwrap hybrid vault key")
	}
	var vaultKey [32]byte
	copy(vaultKey[:], plain)
	return vaultKey, nil
}

// NIST SP 800-227 section 4.6.3, KeyCombine^CCA_H (equation 17):
// SHA3-256(K1 || K2 || c1 || c2 || ek1 || ek2 || domain_sep).
// All inputs have fixed lengths: X25519 first, ML-KEM-1024 second.
// The domain identifies the complete secrets v3 wrapping suite. No fallback
// to the legacy KDF is permitted for a v3 recipient.
func hybridWrapKey(classical, quantum, ciphertexts, publicKeys []byte) [32]byte {
	h := sha3.New256()
	h.Write(classical)
	h.Write(quantum)
	h.Write(ciphertexts)
	h.Write(publicKeys)
	h.Write([]byte("secrets-v3-X25519-ML-KEM-1024-SHA3-256-XSalsa20-Poly1305-keywrap"))
	var key [32]byte
	h.Sum(key[:0])
	return key
}
