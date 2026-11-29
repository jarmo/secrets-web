package handlers

import (
  "github.com/satori/go.uuid"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets-web/v3/session"
)

func Edit(c *gin.Context) {
  id, _ := uuid.FromString(c.Param("id"))
  name := c.PostForm("name")
  value := c.PostForm("value")
  sessionVault := c.MustGet("session").(session.Vault)

  _, err := storage.EditSecret(sessionVault.Path, sessionVault.UserKey, id, name, value)
  finishMutation(c, sessionVault, err, "Edited successfully")
}
