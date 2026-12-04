package user

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"

	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/internal/securefile"
)

// Passkeys are optional sidecar records. The password-encrypted account and
// its identity format are unchanged. Credential is public protocol metadata;
// it is interpreted and verified by the WebAuthn relying party, not by user.
type Passkey struct {
	ID           string
	Name         string
	CreatedAt    time.Time
	Credential   json.RawMessage
	Nonce        []byte
	EncryptedKey []byte
}

type PasskeyRecords struct {
	Version                  int
	Keys                     []Passkey
	LastPasswordVerification time.Time
	PasswordFingerprint      [32]byte
}

// PasskeyStore is scoped to an explicit origin and an account record.
// Password changes and recreating a username cannot resurrect old passkeys
// against the current account record. The WebAuthn handle and PRF salt stay stable.
type PasskeyStore struct {
	Directory string
	Origin    string
}

const maxPasskeyFileSize = 8 << 20
const passkeyRecordVersion = 2
const PasswordReminderInterval = 30 * 24 * time.Hour

func (store PasskeyStore) Handle(account User) []byte {
	data, _ := json.Marshal([]string{"secrets/passkey/handle/v1", store.Origin, account.Username, account.Identity.PublicKey})
	digest := sha256.Sum256(data)
	return digest[:]
}

func (store PasskeyStore) Salt(account User) []byte {
	digest := sha256.Sum256(append([]byte("secrets/passkey/prf/v1\x00"), store.Handle(account)...))
	return digest[:]
}

func (store PasskeyStore) location(account User, create bool) (string, os.FileMode, error) {
	if store.Origin == "" || account.Validate() != nil {
		return "", 0, errors.New("Invalid passkey account or origin")
	}
	mode, err := accountFileMode(store.Directory)
	if err != nil {
		return "", 0, err
	}
	directory := filepath.Join(store.Directory, "passkeys")
	if create {
		directoryMode := os.FileMode(0700)
		if mode == 0660 {
			directoryMode = 0770 | os.ModeSetgid
		}
		if err := os.Mkdir(directory, directoryMode); err == nil {
			if err := os.Chmod(directory, directoryMode); err != nil {
				return "", 0, err
			}
		} else if !os.IsExist(err) {
			return "", 0, err
		}
	}
	childMode, err := accountFileMode(directory)
	if err != nil {
		return "", 0, err
	}
	if childMode&^mode != 0 {
		return "", 0, errors.New("Unsafe passkey directory permissions")
	}
	fingerprint := account.Fingerprint()
	// Password changes select a new sidecar; no legacy or stale record fallback.
	return filepath.Join(directory, hex.EncodeToString(store.Handle(account))+"-"+hex.EncodeToString(fingerprint[:])+".json"), childMode, nil
}

func (store PasskeyStore) Load(account User) (PasskeyRecords, error) {
	path, mode, err := store.location(account, false)
	if os.IsNotExist(err) {
		return PasskeyRecords{Version: passkeyRecordVersion}, nil
	}
	if err != nil {
		return PasskeyRecords{}, err
	}
	return readPasskeys(path, mode)
}

func readPasskeys(path string, mode os.FileMode) (PasskeyRecords, error) {
	invalid := errors.New("Invalid passkey record")
	data, err := (securefile.ReadPolicy{MaxSize: maxPasskeyFileSize, AllowedMode: mode, InvalidFile: invalid, ChangedFile: invalid}).Read(path)
	if os.IsNotExist(err) {
		return PasskeyRecords{Version: passkeyRecordVersion}, nil
	}
	if err != nil {
		return PasskeyRecords{}, err
	}
	var records PasskeyRecords
	if err := json.Unmarshal(data, &records); err != nil {
		return records, err
	}
	return records, records.validate()
}

func (records PasskeyRecords) validate() error {
	if records.Version != passkeyRecordVersion {
		return errors.New("Unsupported passkey record version")
	}
	seen := make(map[string]bool)
	for _, key := range records.Keys {
		id, err := base64.RawURLEncoding.Strict().DecodeString(key.ID)
		if err != nil || len(id) == 0 || len(id) > 1024 || seen[key.ID] || key.Name == "" || len(key.Name) > 128 || !json.Valid(key.Credential) || len(key.Nonce) != 12 || len(key.EncryptedKey) != 112 {
			return errors.New("Invalid passkey record")
		}
		seen[key.ID] = true
	}
	return nil
}

// Update serializes mutations across local processes, verifies the account has
// not changed, and commits only on success. Callers must authorize mutations
// (including password confirmation for enrollment/removal) before calling it.
func (store PasskeyStore) Update(account User, change func(*PasskeyRecords) error) error {
	lock, err := lockAccount(store.Directory, account.Username)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	current, err := Load(store.Directory, account.Username)
	if err != nil {
		return err
	}
	if account.Fingerprint() != current.Fingerprint() {
		return errors.New("Account changed; authenticate again")
	}
	path, mode, err := store.location(account, true)
	if err != nil {
		return err
	}
	records, err := readPasskeys(path, mode)
	if err != nil {
		return err
	}
	if err := change(&records); err != nil {
		return err
	}
	if err := records.validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxPasskeyFileSize {
		return errors.New("Passkey record is too large")
	}
	return securefile.ReplacePrivate(path, data, mode, ".passkeys-*")
}

func (records PasskeyRecords) Find(id string) (Passkey, bool) {
	for _, key := range records.Keys {
		if key.ID == id {
			return key, true
		}
	}
	return Passkey{}, false
}

func (records *PasskeyRecords) VerifyPassword(account User, now time.Time) {
	// Only call after successful password authentication. Password changes
	// invalidate existing wrappers independently of this reminder.
	records.PasswordFingerprint = account.Fingerprint()
	records.LastPasswordVerification = now.UTC()
}

func (records PasskeyRecords) PasswordReminder(account User, now time.Time) bool {
	return records.PasswordFingerprint != account.Fingerprint() || records.LastPasswordVerification.IsZero() || records.LastPasswordVerification.After(now) || now.Sub(records.LastPasswordVerification) >= PasswordReminderInterval
}

// NewPasskey wraps the complete identity private key using high-entropy PRF
// output. The domain-separated HMAC KDF and AEAD bind it to the account,
// origin and credential ID. Never persist the PRF result itself.
func (store PasskeyStore) NewPasskey(account User, privateKey *crypto.IdentityPrivateKey, id, name string, credential json.RawMessage, prf []byte) (Passkey, error) {
	if privateKey == nil || base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()) != account.Identity.PublicKey {
		return Passkey{}, errors.New("Passkey identity mismatch")
	}
	box, associated, err := store.passkeyCipher(account, id, prf)
	if err != nil {
		return Passkey{}, err
	}
	nonce := make([]byte, box.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Passkey{}, err
	}
	plain := privateKey.Bytes()
	defer clear(plain)
	return Passkey{ID: id, Name: name, CreatedAt: time.Now().UTC(), Credential: credential, Nonce: nonce, EncryptedKey: box.Seal(nil, nonce, plain, associated)}, nil
}

func (store PasskeyStore) Unlock(account User, key Passkey, prf []byte) (*crypto.IdentityPrivateKey, error) {
	box, associated, err := store.passkeyCipher(account, key.ID, prf)
	if err != nil {
		return nil, err
	}
	const size = 96
	if len(key.Nonce) != box.NonceSize() || len(key.EncryptedKey) != size+box.Overhead() {
		return nil, errors.New("Invalid passkey ciphertext")
	}
	plain, err := box.Open(nil, key.Nonce, key.EncryptedKey, associated)
	if err != nil {
		return nil, errors.New("Unable to unlock passkey")
	}
	defer clear(plain)
	privateKey, err := crypto.NewIdentityPrivateKey(plain)
	if err != nil || base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()) != account.Identity.PublicKey {
		return nil, errors.New("Passkey identity mismatch")
	}
	return privateKey, nil
}

func (store PasskeyStore) passkeyCipher(account User, id string, prf []byte) (cipher.AEAD, []byte, error) {
	if err := account.Validate(); err != nil {
		return nil, nil, err
	}
	if len(prf) != 32 || bytes.Equal(prf, make([]byte, 32)) {
		return nil, nil, errors.New("A compatible WebAuthn PRF result is required")
	}
	fingerprint := account.Fingerprint()
	context, _ := json.Marshal([]string{"secrets/passkey/wrap/v2", store.Origin, account.Username, account.Identity.PublicKey, id, hex.EncodeToString(fingerprint[:])})
	// Single-block counter-mode HMAC-SHA256 KDF (SP 800-108).
	mac := hmac.New(sha256.New, prf)
	mac.Write([]byte{0, 0, 0, 1})
	mac.Write([]byte("secrets/passkey/aes256-gcm/v1\x00"))
	mac.Write(context)
	mac.Write([]byte{0, 0, 1, 0})
	key := mac.Sum(nil)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	box, err := cipher.NewGCM(block)
	return box, context, err
}
