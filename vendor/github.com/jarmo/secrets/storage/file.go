package storage

import (
	"errors"
	"fmt"
	"os"

	"github.com/jarmo/secrets/internal/securefile"
)

// Keep untrusted vault files from causing unbounded allocations before JSON
// parsing or password-based key derivation. The limit includes base64 overhead.
const maxVaultFileSize int64 = 64 << 20

var vaultFilePolicy = securefile.ReadPolicy{
	MaxSize:       maxVaultFileSize,
	AllowedMode:   0777,
	InvalidFile:   errors.New("Vault must be a regular file (not a symlink)"),
	OversizedFile: fmt.Errorf("Vault exceeds maximum size of %d bytes", maxVaultFileSize),
	ChangedFile:   errors.New("Vault file changed or is too large"),
}

func inspectVaultFile(path string) (os.FileInfo, error) {
	return vaultFilePolicy.Inspect(path)
}

func readVaultFile(path string) ([]byte, error) {
	return vaultFilePolicy.Read(path)
}

// writeVaultFile makes the update visible all at once, including for readers
// that do not acquire the writer lock. It also never follows a symlink at the
// destination and never temporarily truncates the previous ciphertext.
func writeVaultFile(path string, data []byte) error {
	if int64(len(data)) > maxVaultFileSize {
		return vaultFilePolicy.OversizedFile
	}
	mode := os.FileMode(0600)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return vaultFilePolicy.InvalidFile
		}
		// Preserve group access for encrypted vaults that already have it,
		// but never preserve permissions granted to other users.
		if info.Mode().Perm()&0007 == 0 {
			mode |= info.Mode().Perm() & 0060
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	return securefile.Replace(path, data, mode, ".secrets-vault-*")
}
