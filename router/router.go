package router

import (
  "html/template"
  "net/http"

  "github.com/gin-contrib/sessions"

  "github.com/gin-contrib/secure"
  "github.com/gin-gonic/gin"
  "github.com/jarmo/secrets-web/v6/middleware"
  "github.com/jarmo/secrets-web/v6/internal/diagnostics"
  "github.com/jarmo/secrets-web/v6/passkeys"
  "github.com/jarmo/secrets-web/v6/handlers"
  "github.com/jarmo/secrets-web/v6/session"
  "github.com/jarmo/secrets-web/v6/assets"
  "github.com/jarmo/secrets-web/v6/templates"
  "github.com/jarmo/secrets/storage"
  "github.com/jarmo/secrets/storage/path"
)

func Create(configurationPath, usersDirectory, vaultsDirectory string, prodModeEnabled bool) *gin.Engine {
  return CreateWithPasskeys(configurationPath, usersDirectory, vaultsDirectory, prodModeEnabled, nil)
}

func CreateWithPasskeys(configurationPath, usersDirectory, vaultsDirectory string, prodModeEnabled bool, passkeyService *passkeys.Service) *gin.Engine {
  // Gin debug and default recovery logs can contain request URLs and headers.
  gin.SetMode(gin.ReleaseMode)
  router := gin.New()
  // Forwarded client addresses are trusted only for explicitly configured peers.
  router.SetTrustedProxies(nil)
  router.TrustedPlatform = ""
  router.RemoteIPHeaders = []string{"X-Forwarded-For"}
  router.Use(diagnostics.Requests(), diagnostics.Recovery())

  if prodModeEnabled {
    policy := secure.DefaultConfig()
    policy.STSSeconds = 31536000
    policy.STSIncludeSubdomains = false
    policy.STSPreload = false
    policy.SSLProxyHeaders = nil // TLS is mandatory even behind a proxy.
    policy.ReferrerPolicy = "no-referrer"
    policy.FeaturePolicy = "camera 'none'; microphone 'none'; geolocation 'none'"
    router.Use(secure.New(policy))
  }

  router.SetHTMLTemplate(initTemplates())
  router.Use(session.CreateCookie(prodModeEnabled))
  router.Use(middleware.CacheControl())
  router.Use(middleware.RequestSize())
  if passkeyService != nil {
    router.Use(func(c *gin.Context) {
      c.Set("passkeyStore", passkeyService.Store)
      c.Next()
    })
  }
  router.Use(middleware.CsrfProtection())
  router.StaticFS("/public/assets", http.FS(assets.Files))
  source := path.VaultSource{ConfigurationPath: configurationPath, Directory: vaultsDirectory}
  initRoutes(router, source, usersDirectory, session.NewUserSessions(usersDirectory), passkeyService)

  return router
}

func initRoutes(router *gin.Engine, source path.VaultSource, usersDirectory string, users *session.UserSessions, passkeyService *passkeys.Service) {
  authLimit := middleware.NewAuthLimiter()
  router.POST("/logout", handlers.Logout(users))
  router.GET("/session/status", func(c *gin.Context) {
    userSession, ok := users.Inspect(c)
    if !ok {
      diagnostics.ReasonIfUnset(c, "session_required")
      c.Status(401)
      return
    }
    if vaultName := c.Query("vault"); vaultName != "" {
      vaultPath, err := source.Get(vaultName)
      if err != nil {
        diagnostics.Failure(c, "vault_resolution_failed", err)
        c.Status(403)
        return
      }
      if err := storage.CanAccessForUser(vaultPath, userSession.PrivateKey); err != nil {
        diagnostics.Failure(c, "vault_access_failed", err)
        c.Status(403)
        return
      }
    }
    c.Status(204)
  })
  userRoutes := router.Group("", func(c *gin.Context) {
    userSession, ok := users.Current(c)
    if !ok {
      diagnostics.ReasonIfUnset(c, "session_required")
      c.Redirect(303, "/")
      c.Abort()
      return
    }
    c.Set("userSession", userSession)
  })
  if passkeyService != nil {
    userRoutes.POST("/settings/passkeys/begin", authLimit.Limit(), passkeyService.BeginRegistration)
    userRoutes.POST("/settings/passkeys/register", authLimit.Limit(), passkeyService.FinishRegistration)
    userRoutes.POST("/settings/passkeys/finish", authLimit.Limit(), passkeyService.FinishEnrollment)
    userRoutes.POST("/settings/passkeys/remove", authLimit.Limit(), passkeyService.Remove(users))
    userRoutes.GET("/verify-password", handlers.PasswordReminder)
    userRoutes.POST("/verify-password", authLimit.Limit(), passkeyService.VerifyPassword())
    router.POST("/login/passkey/begin", authLimit.Limit(), passkeyService.BeginLogin)
    router.POST("/login/passkey/finish", authLimit.Limit(), passkeyService.FinishLogin(users))
  }
  userRoutes.GET("/settings", handlers.VaultNavigation(source), handlers.Settings)
  userRoutes.POST("/settings/password", authLimit.Limit(), handlers.ChangeUserPassword(usersDirectory, users))
  userRoutes.GET("/vaults", handlers.VaultNavigation(source), handlers.Vaults())
  userRoutes.POST("/vaults", handlers.VaultNavigation(source), handlers.FilterVaults)
  userVault := userRoutes.Group("/vaults/:vaultName", middleware.VaultAccess(source))
  userVault.GET("", handlers.VaultNavigation(source), handlers.Index)
  userVault.POST("/secrets", handlers.List)
  userVault.GET("/:id/value", handlers.SecretValue)
  userVault.POST("", middleware.ParseSecretForm(), handlers.Create)
  userVault.PUT("/:id", middleware.ParseSecretForm(), handlers.Edit)
  userVault.DELETE("/:id", handlers.Delete)

  router.GET("/login", func(c *gin.Context) { c.Redirect(http.StatusSeeOther, "/") })
  router.POST("/login", authLimit.Limit(), handlers.Login(usersDirectory, users))
  router.GET("/activate", handlers.ActivationForm)
  router.POST("/activate", authLimit.Limit(), handlers.Activate(usersDirectory))

  router.GET("/", func(c *gin.Context) {
    if _, ok := users.Current(c); ok {
      c.Redirect(303, "/vaults")
      return
    }
    // A new tab or refreshed document has no in-memory tab token. Show the
    // login form without clearing the cookie used by a different open tab.
    c.HTML(http.StatusUnauthorized, templates.Path("login"), gin.H{
      "csrfToken": middleware.CsrfToken(sessions.Default(c)),
      "authPage": true,
      "passkeysEnabled": passkeyService != nil,
    })
  })
}

func initTemplates() *template.Template {
  if templates, err := templates.Create(); err != nil {
    panic(err)
  } else {
    return templates
  }
}
