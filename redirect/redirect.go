package redirect

import (
	"net/http"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/jarmo/secrets-web/v4/internal/diagnostics"
)

func WithMessage(c *gin.Context, path string, message string) {
	session := sessions.Default(c)
	session.AddFlash(message)
	if err := session.Save(); err != nil {
		diagnostics.Failure(c, "flash_save_failed", err)
	}
	redirect(c, path)
}

func Message(c *gin.Context) interface{} {
	session := sessions.Default(c)
	if flashes := session.Flashes(); len(flashes) > 0 {
		message := flashes[0].(string)
		if err := session.Save(); err != nil {
			diagnostics.Failure(c, "flash_save_failed", err)
		}
		return message
	} else {
		return nil
	}
}

func redirect(c *gin.Context, path string) {
	c.Redirect(http.StatusSeeOther, path)
	c.AbortWithStatus(http.StatusSeeOther)
}
