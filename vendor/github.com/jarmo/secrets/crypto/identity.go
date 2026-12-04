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
	hybridPrivateSize = 32 + 64 // X25519 scalar and independent ML-KEM seed
	hybridPublicSize  = 32 + 1568
)

type Identity struct {
	PublicKey  string
	PrivateKey Encrypted
}

// IdentityPrivateKey and IdentityPublicKey keep algorithm-specific types out
// of callers. Both components are required.
type IdentityPrivateKey struct {
	classical *ecdh.PrivateKey
	quantum   *mlkem.DecapsulationKey1024
}

type IdentityPublicKey struct {
	classical *ecdh.PublicKey
	quantum   *mlkem.EncapsulationKey1024
}

// NewIdentityPrivateKey parses the private serialization. Never log or persist
// Bytes() without encryption.
func NewIdentityPrivateKey(data []byte) (*IdentityPrivateKey, error) {
	if len(data) != hybridPrivateSize {
		return nil, errors.New("Invalid identity private key length")
	}
	classical, err := ecdh.X25519().NewPrivateKey(data[:32])
	if err != nil {
		return nil, err
	}
	quantum, err := mlkem.NewDecapsulationKey1024(data[32:])
	if err != nil {
		return nil, err
	}
	return &IdentityPrivateKey{classical: classical, quantum: quantum}, nil
}

func (key *IdentityPrivateKey) Bytes() []byte {
	result := key.classical.Bytes()
	seed := key.quantum.Bytes()
	defer wipeShared(seed)
	// Avoid leaving a second plaintext copy of the X25519 key on append.
	combined := make([]byte, hybridPrivateSize)
	copy(combined, result)
	copy(combined[32:], seed)
	wipeShared(result)
	return combined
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
	return &IdentityPublicKey{classical: key.classical.PublicKey(), quantum: key.quantum.EncapsulationKey()}
}

func (key *IdentityPublicKey) Bytes() []byte {
	return append(key.classical.Bytes(), key.quantum.Bytes()...)
}

func (key *IdentityPublicKey) Equal(other *IdentityPublicKey) bool {
	return key != nil && other != nil && hmac.Equal(key.Bytes(), other.Bytes())
}

func (identity Identity) ParsePublicKey() (*IdentityPublicKey, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(identity.PublicKey)
	if err != nil || len(data) != hybridPublicSize {
		return nil, errors.New("Invalid user identity: invalid public key")
	}
	classical, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return nil, err
	}
	quantum, err := mlkem.NewEncapsulationKey1024(data[32:])
	if err != nil {
		return nil, errors.New("Invalid user identity: invalid ML-KEM public key")
	}
	return &IdentityPublicKey{classical: classical, quantum: quantum}, nil
}

func NewIdentity(password []byte) (Identity, error) {
	if len(password) == 0 {
		return Identity{}, errors.New("A user password is required")
	}
	classical, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	quantum, err := mlkem.GenerateKey1024()
	if err != nil {
		return Identity{}, err
	}
	return encryptIdentity(password, &IdentityPrivateKey{classical: classical, quantum: quantum})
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
	_, err := identity.ParsePublicKey()
	if err != nil {
		return err
	}
	if err := validateEncryptedPrivateKey(identity.PrivateKey, hybridPrivateSize); err != nil {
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

func ChangeIdentityPassword(currentPassword, newPassword []byte, identity Identity) (Identity, error) {
	if len(newPassword) == 0 {
		return Identity{}, errors.New("A user password is required")
	}
	key, err := UnlockIdentity(currentPassword, identity)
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
