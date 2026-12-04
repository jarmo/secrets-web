package cli

import (
  "github.com/docopt/docopt-go"
  "github.com/jarmo/secrets-web/v6/cli/command"
)

func Command(version string, args []string) command.Executable {
  arguments, _ := docopt.Parse(createUsage(), args, true, version, false)
  return createCommand(arguments)
}

func createUsage() string {
  return `secrets-web COMMAND [OPTIONS]

Usage:
  secrets-web (-h | --help)
  secrets-web (-v | --version)
  secrets-web serve --cert=CERT_PATH --cert-priv-key=CERT_PRIVATE_KEY_PATH [--config=CONFIG_PATH] [--host=HOST] [--port=PORT] [--pid=PID_PATH] [--users-dir=USERS_DIR] [--vaults-dir=VAULTS_DIR] [--webauthn-origin=ORIGIN] [--trusted-proxy=IP_OR_CIDR] [--debug]

Options:
  --config CONFIG_PATH                      Vault configuration file (defaults to the CLI configuration).
  --cert CERT_PATH                          HTTPS certificate path.
  --cert-priv-key CERT_PRIVATE_KEY_PATH     HTTPS certificate private key path.
  --host HOST                               Host to bind to. Defaults to 0.0.0.0.
  --port PORT                               Port to listen on. Defaults to 9090.
  --pid PID_PATH                            Save PID to file.
  --users-dir USERS_DIR                     User account directory (defaults to the CLI user directory).
  --vaults-dir VAULTS_DIR                   Vault directory (overrides VaultsDir in configuration).
  --webauthn-origin ORIGIN                  Enable passkeys for this exact origin (e.g. https://secrets.example.com).
  --trusted-proxy IP_OR_CIDR               Comma-separated trusted proxy IPs/CIDRs (default: none).
  --debug                                   Log successful read requests as well as errors and mutations.
  -h --help                                 Show this screen.
  -v --version                              Show version.`
}

func createCommand(arguments map[string]interface {}) command.Executable {
  configPath := argument(arguments, "--config")

  if arguments["serve"].(bool) {
    certificatePath := argument(arguments, "--cert")
    certificatePrivKeyPath := argument(arguments, "--cert-priv-key")
    host := argument(arguments, "--host")
    port := argument(arguments, "--port")
    pid := argument(arguments, "--pid")
    usersDirectory := argument(arguments, "--users-dir")
    vaultsDirectory := argument(arguments, "--vaults-dir")
    return command.Serve{ConfigurationPath: configPath, CertificatePath: certificatePath, CertificatePrivKeyPath: certificatePrivKeyPath, Host: host, Port: port, Pid: pid, UsersDirectory: usersDirectory, VaultsDirectory: vaultsDirectory, WebAuthnOrigin: argument(arguments, "--webauthn-origin"), TrustedProxy: argument(arguments, "--trusted-proxy"), Debug: arguments["--debug"] == true}
  } else {
    return nil
  }
}

func argument(arguments map[string]interface {}, name string) string {
  if value, hasValue := arguments[name].(string); hasValue {
    return value
  } else {
    return ""
  }
}
