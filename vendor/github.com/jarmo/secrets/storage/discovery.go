package storage

import (
	"crypto/ecdh"

	"github.com/jarmo/secrets/storage/path"
)

// AccessibleVaults returns the discovered vaults whose wrapped vault key can
// be unlocked by privateKey, without decrypting their secret contents.
// Invalid and inaccessible vaults are skipped; discovery errors are returned.
func AccessibleVaults(source path.VaultSource, privateKey *ecdh.PrivateKey) ([]path.VaultFile, error) {
	vaults, err := source.Vaults()
	if err != nil {
		return nil, err
	}
	accessible := make([]path.VaultFile, 0, len(vaults))
	for _, vault := range vaults {
		if err := CanAccessForUser(vault.Path, privateKey); err == nil {
			accessible = append(accessible, vault)
		}
	}
	return accessible, nil
}
