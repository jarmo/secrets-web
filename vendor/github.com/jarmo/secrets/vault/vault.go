package vault

import (
  "errors"
  "github.com/jarmo/secrets/secret"
  "github.com/jarmo/secrets/vault/add"
  "github.com/jarmo/secrets/vault/list"
  "github.com/jarmo/secrets/vault/delete"
  "github.com/jarmo/secrets/vault/edit"
  "github.com/satori/go.uuid"
)

var ErrSecretNotFound = errors.New("Secret by specified id not found!")

func List(secrets []secret.Secret, filter string) []secret.Secret {
  return list.Execute(secrets, filter)
}

func Add(secrets []secret.Secret, name, value string) (secret.Secret, []secret.Secret) {
  newSecret, newSecrets := add.Execute(secrets, name, value)
  return newSecret, newSecrets
}

func Delete(secrets []secret.Secret, id uuid.UUID) (*secret.Secret, []secret.Secret, error) {
  existingSecretIndex := findIndexById(secrets, id)
  if existingSecretIndex == -1 {
    return nil, secrets, ErrSecretNotFound
  }

  deletedSecret, newSecrets := delete.Execute(secrets, existingSecretIndex)
  return &deletedSecret, newSecrets, nil
}

func Edit(secrets []secret.Secret, id uuid.UUID, newName, newValue string) (*secret.Secret, []secret.Secret, error) {
  existingSecretIndex := findIndexById(secrets, id)
  if existingSecretIndex == -1 {
    return nil, secrets, ErrSecretNotFound
  }

  editedSecret, newSecrets := edit.Execute(secrets, existingSecretIndex, newName, newValue)
  return &editedSecret, newSecrets, nil
}

func findIndexById(secrets []secret.Secret, id uuid.UUID) int {
  for index, secret := range secrets {
    if secret.Id == id {
      return index
    }
  }

  return -1
}
