package storage

import (
	"encoding/json"
	"fmt"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/internal/securefile"
)

func vaultVersion(data []byte) (int, error) {
	var header struct{ Version int }
	if err := json.Unmarshal(data, &header); err != nil {
		return 0, err
	}
	if header.Version == 0 || header.Version == 1 || header.Version == 2 {
		return 0, crypto.ErrLegacyVault
	}
	if header.Version != 3 {
		return 0, fmt.Errorf("Unsupported vault version: %d", header.Version)
	}
	return header.Version, nil
}

func initializeVaultFile(path string, data []byte) error {
	if int64(len(data)) > maxVaultFileSize {
		return vaultFilePolicy.OversizedFile
	}
	return securefile.WriteExclusive(path, data, 0600, false)
}
