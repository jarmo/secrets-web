package session

import (
  "crypto/ecdh"
  "net/url"

  "github.com/jarmo/secrets/secret"
)

type Vault struct {
  Name string
  Path string
  Secrets []secret.Secret
  UserKey *ecdh.PrivateKey
}

func (vault Vault) URL() string {
  return "/vaults/" + url.PathEscape(vault.Name)
}

