package user

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/jarmo/secrets/crypto"
)

type User struct {
	Version  int
	Username string
	Identity crypto.Identity
}

var validUsername = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// NormalizeUsername validates an ASCII username and returns its lowercase
// canonical spelling. Only canonical usernames are stored on disk.
func NormalizeUsername(username string) (string, error) {
	if !validUsername.MatchString(username) {
		return "", errors.New("Invalid user username")
	}
	username = strings.ToLower(username)
	if strings.HasSuffix(username, ".pending") {
		return "", errors.New("Usernames ending in .pending are reserved; existing accounts require migration")
	}
	return username, nil
}

// ValidateUsername checks user input, accepting any ASCII letter case.
func ValidateUsername(username string) error {
	_, err := NormalizeUsername(username)
	return err
}

func validateStoredUsername(username string) error {
	canonical, err := NormalizeUsername(username)
	if err != nil {
		return err
	}
	if canonical != username {
		return errors.New("Stored usernames must be lowercase")
	}
	return nil
}

func New(username string, password []byte) (User, error) {
	username, err := NormalizeUsername(username)
	if err != nil {
		return User{}, err
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	identity, err := crypto.NewIdentity(password)
	if err != nil {
		return User{}, err
	}
	return User{Version: 2, Username: username, Identity: identity}, nil
}

func (user User) Validate() error {
	if (user.Version != 1 && user.Version != 2) || validateStoredUsername(user.Username) != nil {
		return errors.New("Invalid user record")
	}
	if err := crypto.ValidateIdentity(user.Identity); err != nil {
		return err
	}
	if (user.Version == 2) != user.Identity.Hybrid() {
		return errors.New("User version does not match identity format")
	}
	return nil
}

func (user User) Unlock(password []byte) (*crypto.IdentityPrivateKey, error) {
	if err := user.Validate(); err != nil {
		return nil, err
	}
	return crypto.UnlockIdentity(password, user.Identity)
}

func (user User) ChangePassword(currentPassword, newPassword []byte) (User, error) {
	if err := ValidatePassword(newPassword); err != nil {
		return User{}, err
	}
	if err := validatePasswordDifference(currentPassword, newPassword); err != nil {
		return User{}, err
	}
	if err := user.Validate(); err != nil {
		return User{}, err
	}
	identity, err := crypto.ChangeIdentityPassword(currentPassword, newPassword, user.Identity)
	if err != nil {
		return User{}, err
	}
	user.Identity = identity
	user.Version = 2
	return user, nil
}

// Fingerprint changes whenever the password-encrypted account record changes.
// User contains only JSON-serializable fields; passkey sidecars are excluded.
func (user User) Fingerprint() [sha256.Size]byte {
	data, _ := json.Marshal(user)
	return sha256.Sum256(data)
}
