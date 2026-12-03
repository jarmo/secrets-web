package storage

import (
	"github.com/jarmo/secrets/internal/securefile"
)

func lock(path string) (*securefile.FileLock, error) {
	return securefile.Lock(path, 0640, "Vault")
}
