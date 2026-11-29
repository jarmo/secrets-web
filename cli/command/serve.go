package command

import (
  "errors"
  "os"
  "net/http"
  "io/ioutil"
  "strconv"

  "github.com/jarmo/secrets-web/v3/router"
  "github.com/jarmo/secrets-web/v3/internal/diagnostics"
  "github.com/jarmo/secrets-web/v3/passkeys"
  "github.com/jarmo/secrets/storage/path"
)

type Serve struct {
  ConfigurationPath string
  CertificatePath string
  CertificatePrivKeyPath string
  Host string
  Port string
  Pid string
  UsersDirectory string
  VaultsDirectory string
  WebAuthnOrigin string
  Debug bool
}

func (command Serve) Execute() {
  diagnostics.Configure(command.Debug)
  defer func() {
    if recover() != nil {
      diagnostics.StartupFailure("startup_panic", nil)
      os.Exit(1)
    }
  }()
  if err := serveUntilExit(command); err != nil {
    os.Exit(1)
  }
}

func serveUntilExit(command Serve) (err error) {
  stage := "tls_configuration"
  defer func() {
    if err != nil {
      diagnostics.StartupFailure(stage, err)
    }
  }()
  isProdMode, err := useTLS(command.CertificatePath, command.CertificatePrivKeyPath)
  if err != nil {
    return err
  }
  stage = "listener_configuration"
  if !isProdMode && command.Host != "" && command.Host != "localhost" && command.Host != "127.0.0.1" && command.Host != "::1" {
    return errors.New("HTTP development mode is restricted to localhost")
  }
  stage = "storage_configuration"
  configurationPath, usersDirectory, err := resolveStoragePaths(command.ConfigurationPath, command.UsersDirectory, command.VaultsDirectory)
  if err != nil {
    return err
  }
  stage = "webauthn_configuration"
  port := argumentOrDefault(command.Port, "9090")
  if !isProdMode && command.WebAuthnOrigin != "" && command.WebAuthnOrigin != "http://localhost:"+port && !(port == "80" && command.WebAuthnOrigin == "http://localhost") {
    return errors.New("Development WebAuthn origin must match the localhost server port")
  }
  passkeyService, err := passkeys.New(usersDirectory, command.WebAuthnOrigin, isProdMode)
  if err != nil {
    return err
  }
  router := router.CreateWithPasskeys(configurationPath, usersDirectory, command.VaultsDirectory, isProdMode, passkeyService)

  if command.Pid != "" {
    stage = "pid_file"
    if err := writePidToFile(command.Pid); err != nil {
      return err
    }
  }

  stage = "listen"
  server := &http.Server{Handler: router.Handler(), ErrorLog: diagnostics.HTTPErrorLog()}
  diagnostics.Starting(isProdMode, passkeyService != nil)
  if isProdMode {
    host := argumentOrDefault(command.Host, "0.0.0.0")
    server.Addr = host + ":" + port
    return server.ListenAndServeTLS(command.CertificatePath, command.CertificatePrivKeyPath)
  } else {
    server.Addr = "localhost:" + port
    return server.ListenAndServe()
  }

}

func resolveStoragePaths(configurationPath, usersDirectory, vaultsDirectory string) (string, string, error) {
  configurationPath, err := path.ResolveConfigurationPath(configurationPath)
  if err != nil {
    return "", "", err
  }
  usersDirectory, err = path.ResolveUsersDirectory(configurationPath, usersDirectory)
  if err != nil {
    return "", "", err
  }
  if _, err := (path.VaultSource{ConfigurationPath: configurationPath, Directory: vaultsDirectory}).Vaults(); err != nil {
    return "", "", err
  }
  return configurationPath, usersDirectory, nil
}

func writePidToFile(path string) error {
  return ioutil.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0644)
}

func argumentOrDefault(argument, defaultArgument string) string {
  if argument != "" {
    return argument
  } else {
    return defaultArgument
  }
}

// Only the explicit development sentinel disables TLS. The binary's path
// (including a temporary build/run directory) must never determine whether
// passwords are sent over HTTP or whether session cookies are Secure.
func useTLS(certPath, keyPath string) (bool, error) {
  if certPath == "none" && keyPath == "none" {
    return false, nil
  }
  if certPath == "" || keyPath == "" || certPath == "none" || keyPath == "none" {
    return false, errors.New("An HTTPS certificate and private key are required (use none/none only for local development)")
  }
  return true, nil
}

