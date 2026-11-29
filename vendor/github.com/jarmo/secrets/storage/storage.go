package storage

import (
	"github.com/juju/fslock"
	"github.com/jarmo/secrets/internal/securefile"
)

func lock(path string) (*fslock.Lock, error) {
	return securefile.Lock(path, 0640, "Vault")
}
