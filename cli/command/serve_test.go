package command

import (
  "encoding/json"
  "os"
  "path/filepath"
  "testing"
  "time"
  "net/http"
)

func TestResolveStoragePaths(t *testing.T) {
  configHome := t.TempDir()
  t.Setenv("XDG_CONFIG_HOME", configHome)

  configPath, usersDirectory, err := resolveStoragePaths("", "", "")
  if err != nil {
    t.Fatal(err)
  }
  if expected := filepath.Join(configHome, "secrets", "config.json"); configPath != expected {
    t.Fatalf("Expected configuration path %q, got %q", expected, configPath)
  }
  if expected := filepath.Join(configHome, "secrets", "users"); usersDirectory != expected {
    t.Fatalf("Expected user directory %q, got %q", expected, usersDirectory)
  }

  configPath, usersDirectory, err = resolveStoragePaths("/custom/config.json", "", "")
  if err != nil {
    t.Fatal(err)
  }
  if configPath != "/custom/config.json" || usersDirectory != filepath.Join(configHome, "secrets", "users") {
    t.Fatalf("Unexpected paths: %q, %q", configPath, usersDirectory)
  }

  configPath, usersDirectory, err = resolveStoragePaths("", "/private/users", "")
  if err != nil {
    t.Fatal(err)
  }
  if configPath != filepath.Join(configHome, "secrets", "config.json") || usersDirectory != "/private/users" {
    t.Fatalf("Unexpected paths: %q, %q", configPath, usersDirectory)
  }
}

func TestResolveStoragePathsWithoutXDG(t *testing.T) {
  home := t.TempDir()
  t.Setenv("XDG_CONFIG_HOME", "")
  t.Setenv("HOME", home)

  configPath, usersDirectory, err := resolveStoragePaths("", "", "")
  if err != nil {
    t.Fatal(err)
  }
  expectedDirectory := filepath.Join(home, ".config", "secrets")
  if configPath != filepath.Join(expectedDirectory, "config.json") || usersDirectory != filepath.Join(expectedDirectory, "users") {
    t.Fatalf("Unexpected paths: %q, %q", configPath, usersDirectory)
  }
}

func TestResolveStoragePathsWithExplicitOverrides(t *testing.T) {
  t.Setenv("XDG_CONFIG_HOME", "")
  t.Setenv("HOME", "")
  t.Setenv("USERPROFILE", "")

  configurationPath := filepath.Join(t.TempDir(), "config.json")
  vaultsDirectory := t.TempDir()
  if err := os.WriteFile(configurationPath, []byte(`{"VaultsDir":"`+filepath.ToSlash(vaultsDirectory)+`"}`), 0600); err != nil {
    t.Fatal(err)
  }
  configPath, usersDirectory, err := resolveStoragePaths(configurationPath, "/custom/users", "")
  if err != nil {
    t.Fatal(err)
  }
  if configPath != configurationPath || usersDirectory != "/custom/users" {
    t.Fatalf("Unexpected paths: %q, %q", configPath, usersDirectory)
  }

  if _, _, err := resolveStoragePaths("", "", ""); err == nil {
    t.Fatal("Expected an error without an XDG or home directory")
  }
}

func TestTLSModeDoesNotDependOnExecutableLocation(t *testing.T) {
  for _, tc := range []struct {
    certificate, key string
    tls, valid       bool
  }{
    {"cert.pem", "key.pem", true, true},
    {"none", "none", false, true},
    {"none", "key.pem", false, false},
    {"cert.pem", "none", false, false},
    {"", "", false, false},
  } {
    enabled, err := useTLS(tc.certificate, tc.key)
    if (err == nil) != tc.valid || enabled != tc.tls {
      t.Fatalf("TLS selection for %q/%q: %v %v", tc.certificate, tc.key, enabled, err)
    }
  }
}

func TestDevelopmentHTTPCannotListenPublicly(t *testing.T) {
  err := serveUntilExit(Serve{CertificatePath: "none", CertificatePrivKeyPath: "none", Host: "0.0.0.0"})
  if err == nil {
    t.Fatal("Development HTTP accepted public binding")
  }
}

func TestResolveStoragePathsUsesConfiguredUsersDirectory(t *testing.T) {
  configHome := t.TempDir()
  t.Setenv("XDG_CONFIG_HOME", configHome)
  configurationPath := filepath.Join(configHome, "config.json")
  configured := filepath.Join(configHome, "Dropbox", "users")
  if err := os.WriteFile(configurationPath, []byte(`{"UsersDir":"`+filepath.ToSlash(configured)+`"}`), 0600); err != nil {
    t.Fatal(err)
  }

  _, actual, err := resolveStoragePaths(configurationPath, "", "")
  if err != nil || actual != configured {
    t.Fatalf("Configured users directory: %q, %v", actual, err)
  }
  _, actual, err = resolveStoragePaths(configurationPath, "/explicit/users", "")
  if err != nil || actual != "/explicit/users" {
    t.Fatalf("Explicit override: %q, %v", actual, err)
  }

  if err := os.WriteFile(configurationPath, []byte(`{"UsersDir":"relative/users"}`), 0600); err != nil {
    t.Fatal(err)
  }
  if _, _, err := resolveStoragePaths(configurationPath, "", ""); err == nil {
    t.Fatal("Invalid configured UsersDir was accepted")
  }
}

func TestResolveStoragePathsRejectsOldConfigEvenWithUserOverride(t *testing.T) {
  configurationPath := filepath.Join(t.TempDir(), "config.json")
  for _, contents := range []string{`[]`, `{"Vaults":[]}`, `{"VaultsDir":"relative"}`} {
    if err := os.WriteFile(configurationPath, []byte(contents), 0600); err != nil {
      t.Fatal(err)
    }
    if _, _, err := resolveStoragePaths(configurationPath, "/explicit/users", ""); err == nil {
      t.Fatalf("Accepted unsupported configuration: %s", contents)
    }
  }
}

func TestResolveStoragePathsWithVaultsOverride(t *testing.T) {
  configHome := t.TempDir()
  t.Setenv("XDG_CONFIG_HOME", configHome)
  configurationPath := filepath.Join(configHome, "config.json")
  configuredUsers := filepath.Join(configHome, "users")
  missingVaults := filepath.Join(configHome, "missing-vaults")
  override := t.TempDir()
  data, err := json.Marshal(map[string]string{"VaultsDir": missingVaults, "UsersDir": configuredUsers})
  if err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(configurationPath, data, 0600); err != nil {
    t.Fatal(err)
  }
  if _, _, err := resolveStoragePaths(configurationPath, "", ""); err == nil {
    t.Fatal("Missing configured vault directory was accepted")
  }
  configPath, usersDirectory, err := resolveStoragePaths(configurationPath, "", override)
  if err != nil || configPath != configurationPath || usersDirectory != configuredUsers {
    t.Fatalf("Unexpected storage paths with override: %q, %q, %v", configPath, usersDirectory, err)
  }
  for _, directory := range []string{"relative", missingVaults, configurationPath} {
    if _, _, err := resolveStoragePaths(configurationPath, "", directory); err == nil {
      t.Fatalf("Accepted invalid vault directory override: %q", directory)
    }
  }
  t.Setenv("XDG_CONFIG_HOME", "")
  t.Setenv("HOME", "")
  t.Setenv("USERPROFILE", "")
  if _, _, err := resolveStoragePaths(configurationPath, "/custom/users", override); err != nil {
    t.Fatalf("Explicit storage overrides require a home directory: %v", err)
  }
  if err := os.WriteFile(configurationPath, []byte(`{"Vaults":[]}`), 0600); err != nil {
    t.Fatal(err)
  }
  if _, _, err := resolveStoragePaths(configurationPath, "/custom/users", override); err == nil {
    t.Fatal("Accepted legacy configuration with both directory overrides")
  }
}

func TestResolveStoragePathsWithConfiguredDirectoriesWithoutHome(t *testing.T) {
  t.Setenv("XDG_CONFIG_HOME", "")
  t.Setenv("HOME", "")
  t.Setenv("USERPROFILE", "")
  configuration := filepath.Join(t.TempDir(), "config.json")
  users, vaults := t.TempDir(), t.TempDir()
  data, err := json.Marshal(map[string]string{"UsersDir": users, "VaultsDir": vaults})
  if err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(configuration, data, 0600); err != nil {
    t.Fatal(err)
  }
  configPath, usersDirectory, err := resolveStoragePaths(configuration, "", "")
  if err != nil || configPath != configuration || usersDirectory != users {
    t.Fatalf("Unexpected storage paths: %q, %q, %v", configPath, usersDirectory, err)
  }
}

func TestHTTPServerTimeouts(t *testing.T) {
  server := newHTTPServer(http.NotFoundHandler())
  if server.ReadHeaderTimeout != 5*time.Second || server.ReadTimeout != 15*time.Second || server.WriteTimeout != 30*time.Second || server.IdleTimeout != 60*time.Second { t.Fatal("Unexpected timeouts") }
}

func TestPIDFileDoesNotOverwriteExistingFile(t *testing.T) {
  dir := t.TempDir()
  file, link := filepath.Join(dir,"pid"), filepath.Join(dir,"link")
  if err := writePidToFile(file); err != nil { t.Fatal(err) }
  if err := os.WriteFile(file, []byte("preserve me"), 0644); err != nil { t.Fatal(err) }
  if err := writePidToFile(file); err == nil { t.Fatal("Existing PID file overwritten") }
  if err := os.Symlink(file, link); err != nil { t.Skip(err) }
  if err := writePidToFile(link); err == nil { t.Fatal("PID symlink accepted") }
  if data, err := os.ReadFile(file); err != nil || string(data) != "preserve me" { t.Fatal("PID target modified", err) }
}
