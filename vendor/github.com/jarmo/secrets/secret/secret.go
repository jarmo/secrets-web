package secret

import (
  "fmt"
  "time"
  "github.com/google/uuid"
)

type Secret struct {
  Id uuid.UUID
  Name string
  Value string
  CreatedAt time.Time `json:"createdAt,omitzero"`
  UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

func New(name, value string) Secret {
  now := time.Now().UTC()
  return Secret{Id: uuid.New(), Name: name, Value: value, CreatedAt: now, UpdatedAt: now}
}

// Timestamp returns the most recent known modification or creation time.
// A zero time means that the secret predates timestamp tracking.
func (secret Secret) Timestamp() time.Time {
  if !secret.UpdatedAt.IsZero() {
    return secret.UpdatedAt
  }
  return secret.CreatedAt
}

func (secret Secret) String() string {
  timestamp := secret.Timestamp()
  if !timestamp.IsZero() {
    return fmt.Sprintf("\n[%s]\n%s\n\n%s\n%s", secret.Id, timestamp.Local().Format("2006-01-02 15:04"), secret.Name, secret.Value)
  }
  return fmt.Sprintf("\n[%s]\n%s\n%s", secret.Id, secret.Name, secret.Value)
}
