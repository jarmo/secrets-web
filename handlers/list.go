package handlers

import (
  "net/http"

  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/vault"
  "github.com/jarmo/secrets-web/v3/session"
  "github.com/jarmo/secrets-web/v3/templates"
  uuid "github.com/satori/go.uuid"
)

func List(c *gin.Context) {
  // Read exclusively from the request body, never from URL query parameters.
  // The global body limit also covers these read-only POST requests.
  if err := c.Request.ParseForm(); err != nil {
    c.Status(http.StatusBadRequest)
    return
  }
  filter := c.Request.PostForm.Get("filter")
  vaultSession := c.MustGet("session").(session.Vault)
  result := vault.List(vaultSession.Secrets, filter)

  c.HTML(http.StatusOK, templates.Path("_secrets"), gin.H{
    "secrets": result,
    "vaultPath": vaultSession.URL(),
  })
}

// SecretValue returns just the requested secret after normal tab, session and
// vault access checks. The list and initial page never include secret values.
func SecretValue(c *gin.Context) {
  id, err := uuid.FromString(c.Param("id"))
  if err != nil {
    c.Status(http.StatusBadRequest)
    return
  }
  vaultSession := c.MustGet("session").(session.Vault)
  for _, secret := range vaultSession.Secrets {
    if secret.Id == id {
      c.JSON(http.StatusOK, gin.H{"name": secret.Name, "value": secret.Value})
      return
    }
  }
  c.Status(http.StatusNotFound)
}
