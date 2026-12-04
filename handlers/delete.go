package handlers

import (
  "net/http"
  "github.com/google/uuid"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets-web/v5/session"
)

func Delete(c *gin.Context) {
  id, err := uuid.Parse(c.Param("id"))
  if err != nil { c.String(http.StatusBadRequest, "Invalid secret ID"); return }
  sessionVault := c.MustGet("session").(session.Vault)

  _, err = storage.DeleteSecret(sessionVault.Path, sessionVault.UserKey, id)
  finishMutation(c, sessionVault, err, "Deleted successfully")
}
