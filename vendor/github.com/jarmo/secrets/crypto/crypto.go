package crypto

import (
  "crypto/rand"
  "golang.org/x/crypto/argon2"
)

type argon2idParams struct {
  Time int
  Memory int
  Threads int
}

type Encrypted struct {
  Data string
  Nonce string
  Salt string
  Params map[string]int
}

func GenerateRandomBytes(length int) []byte {
  result := make([]byte, length)
  _, err := rand.Read(result)
  if err != nil {
    panic(err)
  }

  return result
}

func secretKey(password, salt []byte, params map[string]int) [32]byte {
  return argon2idSecretKey(
    password,
    []byte(salt),
    argon2idParams{Time: params["Time"], Memory: params["Memory"], Threads: params["Threads"]},
  )
}

func argon2idSecretKey(password, salt []byte, params argon2idParams) [32]byte {
  keyLength := 32

  secretKeyBytes := argon2.IDKey(
    password,
    salt,
    uint32(params.Time),
    uint32(params.Memory),
    uint8(params.Threads),
    uint32(keyLength),
  )

  var secretKey [32]byte
  copy(secretKey[:], secretKeyBytes)
  wipeShared(secretKeyBytes)

  return secretKey
}

