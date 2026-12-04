package session

import (
  "net/url"

  "github.com/jarmo/secrets/crypto"
  "github.com/jarmo/secrets/secret"
)

type Vault struct {
  Name string
  Path string
  Secrets []secret.Secret
  UserKey *crypto.IdentityPrivateKey
}

func (vault Vault) URL() string {
  return "/vaults/" + url.PathEscape(vault.Name)
}

