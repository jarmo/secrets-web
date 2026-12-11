package edit

import (
  "time"

  "github.com/jarmo/secrets/secret"
)

func Execute(secrets []secret.Secret, index int, newName, newValue string) (secret.Secret, []secret.Secret) {
  editedSecret := secrets[index]
  if editedSecret.Name == newName && editedSecret.Value == newValue {
    return editedSecret, secrets
  }
  now := time.Now().UTC()
  editedSecret.Name = newName
  editedSecret.Value = newValue
  if editedSecret.CreatedAt.IsZero() {
    editedSecret.CreatedAt = now
  }
  editedSecret.UpdatedAt = now
  secrets[index] = editedSecret
  return editedSecret, secrets
}

