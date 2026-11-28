package session

import (
  "crypto/ecdh"
  "net/url"

  "github.com/jarmo/secrets/secret"
  "github.com/jarmo/secrets/storage"
)

type Vault struct {
  Alias string
  Path string
  Secrets []secret.Secret
  UserKey *ecdh.PrivateKey
}

func (vault Vault) URL() string {
  return "/vaults/" + url.PathEscape(vault.Alias)
}

func (vault Vault) Save(secrets []secret.Secret) error {
  return storage.WriteForUser(vault.Path, vault.UserKey, secrets)
}

