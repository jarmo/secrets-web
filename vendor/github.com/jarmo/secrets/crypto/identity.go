package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/nacl/secretbox"
)

const (
	legacyPrivateSize = 32
	hybridPrivateSize = 32 + 64 // X25519 scalar and independent ML-KEM seed
	hybridPublicSize  = 32 + 1568
)

type Identity struct {
	PublicKey  string
	PrivateKey Encrypted
}

// IdentityPrivateKey and IdentityPublicKey keep algorithm-specific types out
// of callers. A legacy identity has only the X25519 component.
type IdentityPrivateKey struct {
	classical *ecdh.PrivateKey
	quantum   *mlkem.DecapsulationKey1024
}

type IdentityPublicKey struct {
	classical *ecdh.PublicKey
	quantum   *mlkem.EncapsulationKey1024
}

func (key *IdentityPrivateKey) Hybrid() bool { return key != nil && key.quantum != nil }
func (key *IdentityPublicKey) Hybrid() bool  { return key != nil && key.quantum != nil }

// NewIdentityPrivateKey parses the private serialization. Never log or persist
// Bytes() without encryption.
func NewIdentityPrivateKey(data []byte) (*IdentityPrivateKey, error) {
	if len(data) != legacyPrivateSize && len(data) != hybridPrivateSize {
		return nil, errors.New("Invalid identity private key length")
	}
	classical, err := ecdh.X25519().NewPrivateKey(data[:32])
	if err != nil {
		return nil, err
	}
	key := &IdentityPrivateKey{classical: classical}
	if len(data) == hybridPrivateSize {
		key.quantum, err = mlkem.NewDecapsulationKey1024(data[32:])
		if err != nil {
			return nil, err
		}
	}
	return key, nil
}

func (key *IdentityPrivateKey) Bytes() []byte {
	result := key.classical.Bytes()
	if key.Hybrid() {
		seed := key.quantum.Bytes()
		defer wipeShared(seed)
		// Avoid leaving a second plaintext copy of the X25519 key on append.
		combined := make([]byte, hybridPrivateSize)
		copy(combined, result)
		copy(combined[32:], seed)
		wipeShared(result)
		return combined
	}
	return result
}

func (key *IdentityPrivateKey) Equal(other *IdentityPrivateKey) bool {
	if key == nil || other == nil {
		return key == other
	}
	left, right := key.Bytes(), other.Bytes()
	defer wipeShared(left)
	defer wipeShared(right)
	return hmac.Equal(left, right)
}

func (key *IdentityPrivateKey) PublicKey() *IdentityPublicKey {
	public := &IdentityPublicKey{classical: key.classical.PublicKey()}
	if key.Hybrid() {
		public.quantum = key.quantum.EncapsulationKey()
	}
	return public
}

func (key *IdentityPublicKey) Bytes() []byte {
	result := key.classical.Bytes()
	if key.Hybrid() {
		result = append(result, key.quantum.Bytes()...)
	}
	return result
}

func (key *IdentityPublicKey) Equal(other *IdentityPublicKey) bool {
	return key != nil && other != nil && hmac.Equal(key.Bytes(), other.Bytes())
}

// SameClassicalIdentity is only for matching legacy membership and detecting
// self-removal across an account upgrade, not for authenticating a v3 key.
func (key *IdentityPublicKey) SameClassicalIdentity(other *IdentityPublicKey) bool {
	return key != nil && other != nil && key.classical.Equal(other.classical)
}

func (identity Identity) ParsePublicKey() (*IdentityPublicKey, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(identity.PublicKey)
	if err != nil || (len(data) != 32 && len(data) != hybridPublicSize) {
		return nil, errors.New("Invalid user identity: invalid public key")
	}
	classical, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return nil, err
	}
	public := &IdentityPublicKey{classical: classical}
	if len(data) == hybridPublicSize {
		public.quantum, err = mlkem.NewEncapsulationKey1024(data[32:])
		if err != nil {
			return nil, errors.New("Invalid user identity: invalid ML-KEM public key")
		}
	}
	return public, nil
}

func (identity Identity) Hybrid() bool {
	public, err := identity.ParsePublicKey()
	return err == nil && public.Hybrid()
}

func NewIdentity(password []byte) (Identity, error) {
	if len(password) == 0 {
		return Identity{}, errors.New("A user password is required")
	}
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	key, err := addQuantumKey(&IdentityPrivateKey{classical: classical})
	if err != nil {
		return Identity{}, err
	}
	return encryptIdentity(password, key)
}

func addQuantumKey(key *IdentityPrivateKey) (*IdentityPrivateKey, error) {
	if key.Hybrid() {
		return key, nil
	}
	quantum, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &IdentityPrivateKey{classical: key.classical, quantum: quantum}, nil
}

func encryptIdentity(password []byte, key *IdentityPrivateKey) (Identity, error) {
	privateBytes := key.Bytes()
	defer wipeShared(privateBytes)
	encrypted, err := encryptSharedPrivateKey(password, privateBytes)
	if err != nil {
		return Identity{}, err
	}
	return Identity{PublicKey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), PrivateKey: encrypted}, nil
}

func ValidateIdentity(identity Identity) error {
	public, err := identity.ParsePublicKey()
	if err != nil {
		return err
	}
	size := legacyPrivateSize
	if public.Hybrid() {
		size = hybridPrivateSize
	}
	if err := validateEncryptedPrivateKey(identity.PrivateKey, size); err != nil {
		return fmt.Errorf("Invalid user identity: %w", err)
	}
	return nil
}

func UnlockIdentity(password []byte, identity Identity) (*IdentityPrivateKey, error) {
	if err := ValidateIdentity(identity); err != nil {
		return nil, err
	}
	privateKey, ok := decryptSharedPrivateKey(password, identity.PrivateKey)
	if !ok {
		return nil, errors.New("Invalid user credentials")
	}
	publicKey, _ := identity.ParsePublicKey()
	if !privateKey.PublicKey().Equal(publicKey) {
		return nil, errors.New("Invalid user identity: public key does not match private key")
	}
	return privateKey, nil
}

// UpgradeIdentity authenticates before generating an independent ML-KEM key.
// The old X25519 public key remains the prefix of the hybrid public key so
// v2 vaults continue to resolve their existing recipients.
func UpgradeIdentity(password []byte, identity Identity) (Identity, *IdentityPrivateKey, error) {
	key, err := UnlockIdentity(password, identity)
	if err != nil {
		return Identity{}, nil, err
	}
	if key.Hybrid() {
		return identity, key, nil
	}
	key, err = addQuantumKey(key)
	if err != nil {
		return Identity{}, nil, err
	}
	updated, err := encryptIdentity(password, key)
	if err != nil {
		return Identity{}, nil, err
	}
	return updated, key, nil
}

func ChangeIdentityPassword(currentPassword, newPassword []byte, identity Identity) (Identity, error) {
	if len(newPassword) == 0 {
		return Identity{}, errors.New("A user password is required")
	}
	key, err := UnlockIdentity(currentPassword, identity)
	if err != nil {
		return Identity{}, err
	}
	key, err = addQuantumKey(key)
	if err != nil {
		return Identity{}, err
	}
	return encryptIdentity(newPassword, key)
}

func validateEncryptedPrivateKey(private Encrypted, size int) error {
	if private.Params["Time"] < 1 || private.Params["Time"] > 10 ||
		private.Params["Memory"] < 8 || private.Params["Memory"] > 256*1024 ||
		private.Params["Threads"] < 1 || private.Params["Threads"] > 16 ||
		private.Params["Memory"] < 8*private.Params["Threads"] {
		return errors.New("unsupported Argon2id parameters")
	}
	salt, err := base64.StdEncoding.DecodeString(private.Salt)
	if err != nil || len(salt) != 32 {
		return errors.New("invalid user salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(private.Nonce)
	if err != nil || len(nonce) != 24 {
		return errors.New("invalid user nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(private.Data)
	if err != nil || len(ciphertext) != size+secretbox.Overhead {
		return errors.New("invalid user private key")
	}
	return nil
}

// defaultIdentityParams is also used to equalize failed account lookup work.
func defaultIdentityParams() map[string]int {
	return map[string]int{"Time": 3, "Memory": 64 * 1024, "Threads": 4}
}

// DummyIdentityUnlock performs the default password KDF without authenticating
// anyone. Call only under a bounded authentication work limiter.
func DummyIdentityUnlock(password []byte) {
	key := secretKey(password, GenerateRandomBytes(32), defaultIdentityParams())
	wipeShared(key[:])
}
