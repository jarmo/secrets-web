package diagnostics

import (
  "encoding/hex"
  "net/http"
  "strings"
  "testing"
)

func TestRequestIDPreservesValidHeader(t *testing.T) {
  for _, expected := range []string{"7a42d31e8bc04f6aa29137da02e15c89", "7A42D31E8BC04F6AA29137DA02E15C89"} {
    header := http.Header{}
    header.Set(requestIDHeader, expected)
    id, err := requestID(header)
    if err != nil || id != expected {
      t.Fatalf("Expected %q, got %q, %v", expected, id, err)
    }
  }
}

func TestRequestIDReplacesInvalidHeader(t *testing.T) {
  valid := strings.Repeat("a", 32)
  seen := map[string]bool{}
  for _, values := range [][]string{
    nil,
    {""},
    {"private-request-id"},
    {strings.Repeat("a", 31)},
    {strings.Repeat("a", 33)},
    {strings.Repeat("g", 32)},
    {" " + valid},
    {valid + "," + valid},
    {valid, valid},
    {valid, "private-request-id"},
  } {
    header := http.Header{}
    for _, value := range values {
      header.Add(requestIDHeader, value)
    }
    id, err := requestID(header)
    if err != nil {
      t.Fatal(err)
    }
    decoded, err := hex.DecodeString(id)
    if err != nil || len(decoded) != 16 || len(id) != 32 {
      t.Fatalf("Expected a 128-bit hexadecimal ID, got %q", id)
    }
    if seen[id] || id == valid {
      t.Fatalf("Expected a fresh generated ID, got %q", id)
    }
    seen[id] = true
  }
}
