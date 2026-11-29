package diagnostics

import (
  "crypto/rand"
  "encoding/hex"
  "net/http"
)

const requestIDHeader = "X-Request-ID"

// Accept IDs from a trusted reverse proxy that overwrites the client header.
// Format validation alone does not establish that the ID is proxy-generated.
func requestID(header http.Header) (string, error) {
  values := header.Values(requestIDHeader)
  if len(values) == 1 && len(values[0]) == 32 {
    if _, err := hex.DecodeString(values[0]); err == nil {
      return values[0], nil
    }
  }
  var id [16]byte
  if _, err := rand.Read(id[:]); err != nil {
    return "", err
  }
  return hex.EncodeToString(id[:]), nil
}
