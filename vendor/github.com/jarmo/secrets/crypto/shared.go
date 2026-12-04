package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jarmo/secrets/secret"
	"golang.org/x/crypto/nacl/secretbox"
)

// Shared is a v3 hybrid user vault.
type Shared struct {
	Version int
	Data    string
	Nonce   string
	Users   []SharedUser
}

type SharedUser struct {
	Name     string
	VaultKey string
}

// ErrLegacyVault identifies vaults requiring an earlier CLI release to migrate.
var ErrLegacyVault = errors.New("Legacy vaults are no longer supported; migrate using secrets-cli 10.x (password-based vaults must first use 7.x)")

// Reject password-recipient data rather than silently discarding it, including
// when it is injected into an otherwise hybrid vault.
func (user *SharedUser) UnmarshalJSON(data []byte) error {
	type recipient SharedUser
	var wire struct {
		recipient
		PublicKey  string
		PrivateKey Encrypted
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.PublicKey != "" || wire.PrivateKey.Data != "" || wire.PrivateKey.Nonce != "" || wire.PrivateKey.Salt != "" || len(wire.PrivateKey.Params) != 0 {
		return ErrLegacyVault
	}
	*user = SharedUser(wire.recipient)
	return nil
}

const maxSharedUsers = 16

func AssociateIdentityForUser(privateKey *IdentityPrivateKey, shared Shared, identity Identity) (Shared, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	if _, err := decryptSharedData(&vaultKey, shared); err != nil {
		return Shared{}, err
	}
	return addIdentity(shared, &vaultKey, identity)
}

func CanAccessSharedForUser(privateKey *IdentityPrivateKey, shared Shared) error {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return err
	}
	wipeShared(vaultKey[:])
	return nil
}

func DecryptSharedForUser(privateKey *IdentityPrivateKey, shared Shared) ([]secret.Secret, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return nil, err
	}
	defer wipeShared(vaultKey[:])
	return decryptSharedData(&vaultKey, shared)
}

func ReencryptSharedForUser(privateKey *IdentityPrivateKey, shared Shared, secrets []secret.Secret) (Shared, error) {
	return UpdateSharedForUser(privateKey, shared, func([]secret.Secret) ([]secret.Secret, error) {
		return secrets, nil
	})
}

// UpdateSharedForUser authenticates and decrypts the existing contents before
// applying an update. The caller must serialize access to persistent storage.
func UpdateSharedForUser(privateKey *IdentityPrivateKey, shared Shared, update func([]secret.Secret) ([]secret.Secret, error)) (Shared, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	secrets, err := decryptSharedData(&vaultKey, shared)
	if err != nil {
		return Shared{}, err
	}
	secrets, err = update(secrets)
	if err != nil {
		return Shared{}, err
	}
	shared.Data, shared.Nonce, err = encryptSharedData(&vaultKey, secrets)
	return shared, err
}

func addIdentity(shared Shared, vaultKey *[32]byte, identity Identity) (Shared, error) {
	if err := ValidateIdentity(identity); err != nil {
		return Shared{}, err
	}
	if len(shared.Users) >= maxSharedUsers {
		return Shared{}, errors.New("Vault user limit reached")
	}
	publicKey, err := identity.ParsePublicKey()
	if err != nil {
		return Shared{}, err
	}
	name := identityUserName(vaultKey, publicKey)
	for _, existing := range shared.Users {
		if existing.Name == name {
			return Shared{}, errors.New("User already has access to the vault")
		}
	}
	wrapped, err := wrapIdentityKey(publicKey, vaultKey)
	if err != nil {
		return Shared{}, err
	}
	shared.Users = append(shared.Users, SharedUser{Name: name, VaultKey: wrapped})
	return shared, nil
}

func identityUserName(vaultKey *[32]byte, publicKey *IdentityPublicKey) string {
	mac := hmac.New(sha256.New, vaultKey[:])
	mac.Write([]byte("secrets-v3-hybrid-identity-user"))
	mac.Write(publicKey.Bytes())
	return "user-" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func unlockIdentity(privateKey *IdentityPrivateKey, shared Shared) ([32]byte, error) {
	if privateKey == nil || privateKey.classical == nil || privateKey.quantum == nil {
		return [32]byte{}, errors.New("User key is required")
	}
	if err := ValidateShared(shared); err != nil {
		return [32]byte{}, err
	}
	for _, user := range shared.Users {
		vaultKey, err := unwrapIdentityKey(privateKey, user.VaultKey)
		if err != nil {
			continue
		}
		if user.Name == identityUserName(&vaultKey, privateKey.PublicKey()) {
			return vaultKey, nil
		}
		wipeShared(vaultKey[:])
	}
	return [32]byte{}, errors.New("User cannot access this vault")
}

func encryptSharedData(key *[32]byte, secrets []secret.Secret) (string, string, error) {
	plain, err := json.Marshal(secrets)
	if err != nil {
		return "", "", err
	}
	defer wipeShared(plain)
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", "", err
	}
	ciphertext := secretbox.Seal(nil, plain, &nonce, key)
	return base64.StdEncoding.EncodeToString(ciphertext), base64.StdEncoding.EncodeToString(nonce[:]), nil
}

func decryptSharedData(key *[32]byte, shared Shared) ([]secret.Secret, error) {
	ciphertext, _ := base64.StdEncoding.DecodeString(shared.Data)
	nonceBytes, _ := base64.StdEncoding.DecodeString(shared.Nonce)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, key)
	if !ok {
		return nil, errors.New("Invalid vault format: vault ciphertext authentication failed")
	}
	defer wipeShared(plaintext)
	var secrets []secret.Secret
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return nil, fmt.Errorf("Invalid vault format: invalid decrypted secrets: %w", err)
	}
	return secrets, nil
}

func encryptSharedPrivateKey(password, privateKey []byte) (Encrypted, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return Encrypted{}, err
	}
	params := defaultIdentityParams()
	key := secretKey(password, salt, params)
	defer wipeShared(key[:])
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Encrypted{}, err
	}
	ciphertext := secretbox.Seal(nil, privateKey, &nonce, &key)
	return Encrypted{
		Data:   base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:  base64.StdEncoding.EncodeToString(nonce[:]),
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Params: params,
	}, nil
}

func decryptSharedPrivateKey(password []byte, encrypted Encrypted) (*IdentityPrivateKey, bool) {
	salt, _ := base64.StdEncoding.DecodeString(encrypted.Salt)
	nonceBytes, _ := base64.StdEncoding.DecodeString(encrypted.Nonce)
	ciphertext, _ := base64.StdEncoding.DecodeString(encrypted.Data)
	key := secretKey(password, salt, encrypted.Params)
	defer wipeShared(key[:])
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, &key)
	if !ok {
		wipeShared(plaintext)
		return nil, false
	}
	defer wipeShared(plaintext)
	privateKey, err := NewIdentityPrivateKey(plaintext)
	return privateKey, err == nil
}

// ValidateShared checks the envelope structure, not ciphertext authenticity.
func ValidateShared(shared Shared) error {
	if shared.Version == 0 || shared.Version == 1 || shared.Version == 2 {
		return ErrLegacyVault
	}
	if shared.Version != 3 || len(shared.Users) == 0 || len(shared.Users) > maxSharedUsers {
		return errors.New("Invalid vault format: unsupported version or user count")
	}
	nonce, err := base64.StdEncoding.DecodeString(shared.Nonce)
	if err != nil || len(nonce) != 24 {
		return errors.New("Invalid vault format: invalid nonce")
	}
	data, err := base64.StdEncoding.DecodeString(shared.Data)
	if err != nil || len(data) < secretbox.Overhead {
		return errors.New("Invalid vault format: invalid ciphertext")
	}
	names := make(map[string]bool)
	for _, user := range shared.Users {
		if strings.TrimSpace(user.Name) == "" || len(user.Name) > 64 || names[user.Name] {
			return errors.New("Invalid vault format: invalid user name")
		}
		names[user.Name] = true
		wrapped, err := base64.StdEncoding.DecodeString(user.VaultKey)
		if err != nil || len(wrapped) != hybridWrappedSize {
			return errors.New("Invalid vault format: invalid wrapped vault key")
		}
		if !strings.HasPrefix(user.Name, "user-") {
			return ErrLegacyVault
		}
		identifier, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(user.Name, "user-"))
		if err != nil || len(identifier) != 32 {
			return errors.New("Invalid vault format: invalid identity user")
		}
	}
	return nil
}

func wipeShared(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
