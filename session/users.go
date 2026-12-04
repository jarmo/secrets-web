package session

import (
  "crypto/rand"
  "crypto/sha256"
  "crypto/subtle"
  "encoding/base64"
  "errors"
  "sync"
  "time"

  "github.com/jarmo/secrets/crypto"
  "github.com/gin-contrib/sessions"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v5/internal/diagnostics"
  "github.com/jarmo/secrets/user"
)

type UserSession struct {
  Username string
  PasswordReminder bool
  passkeyOrigin string
  passkeyID string
  passkeyFingerprint [sha256.Size]byte
  PrivateKey *crypto.IdentityPrivateKey
  identityFingerprint [sha256.Size]byte
  tabTokenHash [sha256.Size]byte
  expiresAt time.Time
}

type UserSessions struct {
  mutex sync.Mutex
  active map[string]UserSession
  usersDirectory string
}

func NewUserSessions(usersDirectory string) *UserSessions {
  return &UserSessions{active: make(map[string]UserSession), usersDirectory: usersDirectory}
}

func (store *UserSessions) Login(c *gin.Context, account user.User, privateKey *crypto.IdentityPrivateKey) error {
  return store.login(c, account, privateKey, "", user.Passkey{})
}

func (store *UserSessions) LoginWithPasskey(c *gin.Context, account user.User, privateKey *crypto.IdentityPrivateKey, origin string, key user.Passkey) error {
  if origin == "" || key.ID == "" {
    return errors.New("Missing passkey identity")
  }
  return store.login(c, account, privateKey, origin, key)
}

func passkeyFingerprint(key user.Passkey) [sha256.Size]byte {
  return sha256.Sum256(append(append([]byte(nil), key.Nonce...), key.EncryptedKey...))
}

func (store *UserSessions) login(c *gin.Context, account user.User, privateKey *crypto.IdentityPrivateKey, origin string, key user.Passkey) error {
  if privateKey == nil {
    return errors.New("Missing user key")
  }
  tokenHash, ok := TabTokenHash(c.GetHeader("X-Tab-Token"))
  if !ok {
    return errors.New("Missing or invalid tab authorization")
  }
  fingerprint := account.Fingerprint()
  idBytes := make([]byte, 32)
  if _, err := rand.Read(idBytes); err != nil {
    return err
  }
  id := base64.RawURLEncoding.EncodeToString(idBytes)
  cookie := sessions.Default(c)
  cookie.Set("userSession", id)
  csrfBytes := make([]byte, 128)
  if _, err := rand.Read(csrfBytes); err != nil { return err }
  csrfToken := base64.StdEncoding.EncodeToString(csrfBytes)
  cookie.Set("csrfToken", csrfToken)
  if err := cookie.Save(); err != nil {
    return err
  }

  c.Header("X-Csrf-Token", csrfToken)
  store.mutex.Lock()
  now := time.Now()
  for existingID, existing := range store.active {
    if !now.Before(existing.expiresAt) || existing.Username == account.Username {
      delete(store.active, existingID)
    }
  }
  store.active[id] = UserSession{Username: account.Username, PrivateKey: privateKey, identityFingerprint: fingerprint, passkeyOrigin: origin, passkeyID: key.ID, passkeyFingerprint: passkeyFingerprint(key), tabTokenHash: tokenHash, expiresAt: now.Add(MaxAgeInSeconds * time.Second)}
  store.mutex.Unlock()
  // Erase expired private keys even if the browser never contacts us again.
  store.scheduleCleanup(id, now.Add(MaxAgeInSeconds * time.Second))
  return nil
}

func (store *UserSessions) scheduleCleanup(id string, deadline time.Time) {
  time.AfterFunc(time.Until(deadline), func() {
    store.mutex.Lock()
    active, found := store.active[id]
    if !found {
      store.mutex.Unlock()
      return
    }
    if !time.Now().Before(active.expiresAt) {
      delete(store.active, id)
      store.mutex.Unlock()
      return
    }
    nextExpiry := active.expiresAt
    store.mutex.Unlock()
    store.scheduleCleanup(id, nextExpiry)
  })
}

func (store *UserSessions) Current(c *gin.Context) (UserSession, bool) {
  return store.current(c, true)
}

func (store *UserSessions) Valid(c *gin.Context) bool {
  _, ok := store.Inspect(c)
  return ok
}

func (store *UserSessions) Inspect(c *gin.Context) (UserSession, bool) {
  return store.current(c, false)
}

func (store *UserSessions) current(c *gin.Context, renew bool) (UserSession, bool) {
  cookie := sessions.Default(c)
  id, ok := cookie.Get("userSession").(string)
  if !ok || id == "" {
    return UserSession{}, false
  }
  store.mutex.Lock()
  defer store.mutex.Unlock()
  userSession, found := store.active[id]
  if !found {
    diagnostics.Reason(c, "session_not_found")
    return UserSession{}, false
  }
  tokenHash, valid := TabTokenHash(c.GetHeader("X-Tab-Token"))
  if !valid || subtle.ConstantTimeCompare(tokenHash[:], userSession.tabTokenHash[:]) != 1 {
    if c.FullPath() != "/" {
      diagnostics.Reason(c, "tab_authorization_failed")
    }
    return UserSession{}, false
  }
  now := time.Now()
  if !now.Before(userSession.expiresAt) {
    diagnostics.Reason(c, "session_expired")
    delete(store.active, id)
    return UserSession{}, false
  }
  account, err := user.Load(store.usersDirectory, userSession.Username)
  if err != nil {
    diagnostics.Failure(c, "session_account_read_failed", err)
    delete(store.active, id)
    cookie.Delete("userSession")
    cookie.Save()
    return UserSession{}, false
  }
  if account.Fingerprint() != userSession.identityFingerprint {
    diagnostics.Reason(c, "session_account_changed")
    delete(store.active, id)
    cookie.Delete("userSession")
    cookie.Save()
    return UserSession{}, false
  }
  if userSession.passkeyID != "" {
    records, err := (user.PasskeyStore{Directory: store.usersDirectory, Origin: userSession.passkeyOrigin}).Load(account)
    key, found := records.Find(userSession.passkeyID)
    if err != nil || !found || passkeyFingerprint(key) != userSession.passkeyFingerprint {
      if err != nil {
        diagnostics.Failure(c, "session_passkey_read_failed", err)
      } else {
        diagnostics.Reason(c, "session_passkey_revoked")
      }
      delete(store.active, id)
      cookie.Delete("userSession")
      cookie.Save()
      return UserSession{}, false
    }
    userSession.PasswordReminder = account.Version == 1 || records.PasswordReminder(account, now)
  }
  if renew {
    cookie.Set("userSession", id)
    if err := cookie.Save(); err != nil {
      diagnostics.Failure(c, "session_renewal_failed", err)
      return UserSession{}, false
    }
    userSession.expiresAt = now.Add(MaxAgeInSeconds * time.Second)
    store.active[id] = userSession
  }
  return userSession, true
}

func (store *UserSessions) Logout(c *gin.Context) error {
  cookie := sessions.Default(c)
  if id, ok := cookie.Get("userSession").(string); ok {
    store.mutex.Lock()
    if userSession, found := store.active[id]; found {
      tokenHash, valid := TabTokenHash(c.GetHeader("X-Tab-Token"))
      if !valid || subtle.ConstantTimeCompare(tokenHash[:], userSession.tabTokenHash[:]) != 1 {
        store.mutex.Unlock()
        return errors.New("Invalid tab authorization")
      }
      for existingID, existing := range store.active {
        if existing.Username == userSession.Username {
          delete(store.active, existingID)
        }
      }
    }
    store.mutex.Unlock()
  }
  cookie.Delete("userSession")
  return cookie.Save()
}

func TabTokenHash(value string) ([sha256.Size]byte, bool) {
  if len(value) != 43 {
    return [sha256.Size]byte{}, false
  }
  decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
  if err != nil || len(decoded) != 32 {
    return [sha256.Size]byte{}, false
  }
  return sha256.Sum256(decoded), true
}
