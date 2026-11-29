package path

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/jarmo/secrets/user"
)

func defaultConfigurationDirectory() (string, error) {
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home := os.Getenv("HOME")
		if home == "" {
			home = os.Getenv("USERPROFILE")
		}
		if home == "" {
			return "", errors.New("cannot determine secrets configuration directory")
		}
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, "secrets"), nil
}

// ResolveConfigurationPath returns an explicit configuration path or the XDG
// default. It does not read or create the configuration file.
func ResolveConfigurationPath(configurationPath string) (string, error) {
	if configurationPath != "" {
		return configurationPath, nil
	}
	directory, err := defaultConfigurationDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "config.json"), nil
}

// ResolveUsersDirectory applies the explicit override, configured UsersDir and
// XDG default in that order. An explicit configuration path is always validated.
// With no configuration path, an override works independently of configuration
// and the home directory (for example, a CLI command using explicit paths).
// This does not inspect or create either storage directory.
func ResolveUsersDirectory(configurationPath, override string) (string, error) {
	if configurationPath == "" && override != "" {
		return override, nil
	}
	configured, err := UsersDirectory(configurationPath)
	if err != nil {
		return "", err
	}
	if override != "" {
		return override, nil
	}
	if configured != "" {
		return configured, nil
	}
	directory, err := defaultConfigurationDirectory()
	if err != nil {
		return "", err
	}
	return user.DefaultDirectory(directory), nil
}
