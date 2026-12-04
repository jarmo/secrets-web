package user

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/internal/securefile"
)

const maxUserFileSize = 16 * 1024

func Register(directory, username string, password []byte) error {
	user, err := New(username, password)
	if err != nil {
		return err
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return err
	}
	data, err := json.MarshalIndent(user, "", "  ")
	if err != nil {
		return err
	}
	return writeExclusiveFile(userPath(directory, user.Username), data)
}

func Load(directory, username string) (User, error) {
	username, err := NormalizeUsername(username)
	if err != nil {
		return User{}, err
	}
	return loadStoredAccount(directory, username)
}

// Discovery uses the actual filename, not a normalized alias.
func loadStoredAccount(directory, username string) (User, error) {
	if err := validateStoredUsername(username); err != nil {
		return User{}, err
	}
	data, err := readAccountFile(directory, userPath(directory, username), maxUserFileSize,
		errors.New("Invalid user file"), errors.New("User file changed or is too large"))
	if err != nil {
		return User{}, err
	}
	var user User
	if err := json.Unmarshal(data, &user); err != nil {
		return User{}, err
	}
	if user.Username != username {
		return User{}, errors.New("User username does not match its file")
	}
	return user, user.Validate()
}

// Authenticate upgrades a legacy account only after successful password
// authentication, using the existing account lock and atomic replacement.
// A password is required; a legacy passkey alone cannot re-encrypt the account.
func Authenticate(directory, username string, password []byte) (User, *crypto.IdentityPrivateKey, error) {
	account, err := Load(directory, username)
	if err != nil {
		return User{}, nil, err
	}
	if account.Version == 2 {
		key, err := account.Unlock(password)
		if err != nil {
			return User{}, nil, err
		}
		return account, key, nil
	}
	lock, err := lockAccount(directory, account.Username)
	if err != nil {
		return User{}, nil, err
	}
	defer lock.Unlock()
	// Another process may have upgraded or changed the account in the meantime.
	account, err = Load(directory, account.Username)
	if err != nil {
		return User{}, nil, err
	}
	identity, key, err := crypto.UpgradeIdentity(password, account.Identity)
	if err != nil {
		return User{}, nil, err
	}
	if account.Version == 2 {
		return account, key, nil
	}
	account.Identity = identity
	account.Version = 2
	if err := replaceAccount(directory, account); err != nil {
		return User{}, nil, err
	}
	return account, key, nil
}

func ChangePassword(directory, username string, currentPassword, newPassword []byte) error {
	username, err := NormalizeUsername(username)
	if err != nil {
		return err
	}
	lock, err := lockAccount(directory, username)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	user, err := Load(directory, username)
	if err != nil {
		return err
	}
	updated, err := user.ChangePassword(currentPassword, newPassword)
	if err != nil {
		return err
	}
	return replaceAccount(directory, updated)
}

func replaceAccount(directory string, updated User) error {
	data, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return err
	}
	mode, err := accountFileMode(directory)
	if err != nil {
		return err
	}
	return securefile.ReplacePrivate(userPath(directory, updated.Username), data, mode, ".user-*")
}

func userPath(directory, username string) string {
	return filepath.Join(directory, username+userFileSuffix)
}

func ensurePrivateDirectory(directory string) error {
	if err := securefile.MakePrivateDirectory(directory); err != nil {
		return err
	}
	return checkPrivateDirectory(directory)
}

func checkPrivateDirectory(directory string) error {
	_, err := accountFileMode(directory)
	return err
}

func accountFileMode(directory string) (os.FileMode, error) {
	return securefile.PrivateDirectoryMode(directory)
}

func readAccountFile(directory, path string, maxSize int64, invalidFile, changedFile error) ([]byte, error) {
	allowedMode, err := accountFileMode(directory)
	if err != nil {
		return nil, err
	}
	policy := securefile.ReadPolicy{
		MaxSize:     maxSize,
		AllowedMode: allowedMode,
		InvalidFile: invalidFile,
		ChangedFile: changedFile,
	}
	return policy.Read(path)
}

func writeExclusiveFile(path string, data []byte) error {
	mode, err := accountFileMode(filepath.Dir(path))
	if err != nil {
		return err
	}
	return securefile.WriteExclusivePrivate(path, data, mode)
}

// Password changes, destruction and passkey updates use the same stable
// account lock. It contains no credentials and need not be synchronized.
func lockAccount(directory, username string) (*securefile.FileLock, error) {
	if err := validateStoredUsername(username); err != nil {
		return nil, err
	}
	mode, err := accountFileMode(directory)
	if err != nil {
		return nil, err
	}
	return securefile.Lock(userPath(directory, username), mode, "Account")
}

func Destroy(directory, username string) error {
	username, err := NormalizeUsername(username)
	if err != nil {
		return err
	}
	lock, err := lockAccount(directory, username)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	if _, err := Load(directory, username); err != nil {
		return err
	}
	return os.Remove(userPath(directory, username))
}
