package handlers

import (
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets-web/v5/session"
)

func Create(c *gin.Context) {
  name := c.PostForm("name")
  value := c.PostForm("value")
  sessionVault := c.MustGet("session").(session.Vault)

  _, err := storage.AddSecret(sessionVault.Path, sessionVault.UserKey, name, value)
  finishMutation(c, sessionVault, err, "Added successfully")
}
