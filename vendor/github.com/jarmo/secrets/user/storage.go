package user

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jarmo/secrets/internal/securefile"
	"github.com/juju/fslock"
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
	return writeExclusiveFile(userPath(directory, username), data)
}

func Load(directory, username string) (User, error) {
	if err := ValidateUsername(username); err != nil {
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

func Authenticate(directory, username string, password []byte) (User, *ecdh.PrivateKey, error) {
	user, err := Load(directory, username)
	if err != nil {
		return User{}, nil, err
	}
	privateKey, err := user.Unlock(password)
	if err != nil {
		return User{}, nil, err
	}
	return user, privateKey, nil
}

func ChangePassword(directory, username string, currentPassword, newPassword []byte) error {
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
	data, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return err
	}
	mode, err := accountFileMode(directory)
	if err != nil {
		return err
	}
	return securefile.Replace(userPath(directory, username), data, mode, ".user-*")
}

func userPath(directory, username string) string {
	return filepath.Join(directory, username+userFileSuffix)
}

func ensurePrivateDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	return checkPrivateDirectory(directory)
}

func checkPrivateDirectory(directory string) error {
	_, err := accountFileMode(directory)
	return err
}

// Group access is allowed only when an administrator explicitly opts in by
// configuring a setgid, group-writable users directory (typically 2770).
func accountFileMode(directory string) (os.FileMode, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() || info.Mode().Perm()&0007 != 0 {
		return 0, fmt.Errorf("User directory must be private or shared with a trusted group: %s", directory)
	}
	group := info.Mode().Perm() & 0070
	if group == 0 {
		return 0600, nil
	}
	if group != 0070 || info.Mode()&os.ModeSetgid == 0 {
		return 0, fmt.Errorf("Shared user directory must be setgid and group-writable: %s", directory)
	}
	return 0660, nil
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
	return securefile.WriteExclusive(path, data, mode, true)
}

// Password changes, destruction and passkey updates use the same stable
// account lock. It contains no credentials and need not be synchronized.
func lockAccount(directory, username string) (*fslock.Lock, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	mode, err := accountFileMode(directory)
	if err != nil {
		return nil, err
	}
	return securefile.Lock(userPath(directory, username), mode, "Account")
}

func Destroy(directory, username string) error {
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
