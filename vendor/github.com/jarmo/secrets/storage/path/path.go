package path

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jarmo/secrets/internal/securefile"
)

const maxConfigurationSize int64 = 1 << 20

type configuration struct {
	UsersDir  string
	VaultsDir string
}

// UsersDirectory returns the configured account directory, or an empty string
// when the setting (or configuration file) is absent. Callers supply the
// default in that case. An empty configuration path selects the XDG default.
func UsersDirectory(configurationPath string) (string, error) {
	conf, err := readConfiguration(configurationPath)
	return conf.UsersDir, err
}

func readConfiguration(configurationPath string) (configuration, error) {
	configurationPath, err := ResolveConfigurationPath(configurationPath)
	if err != nil {
		return configuration{}, err
	}
	conf, err := loadConfiguration(configurationPath)
	if os.IsNotExist(err) {
		return configuration{}, nil
	}
	return conf, err
}

// VaultsDirectory returns the configured directory or the XDG default.
func VaultsDirectory(configurationPath string) (string, error) {
	directory, _, err := vaultsDirectory(configurationPath)
	return directory, err
}

func vaultsDirectory(configurationPath string) (string, bool, error) {
	conf, err := readConfiguration(configurationPath)
	if err != nil {
		return "", false, err
	}
	if conf.VaultsDir != "" {
		return filepath.Clean(conf.VaultsDir), false, nil
	}
	directory, err := defaultConfigurationDirectory()
	if err != nil {
		return "", false, err
	}
	return filepath.Join(directory, "vaults"), true, nil
}

func validVaultName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") {
		return false
	}
	for _, char := range name {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return true
}

func checkDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("VaultsDir must be a directory, not a symlink: %s", directory)
	}
	return nil
}

// VaultSource selects vaults from the configuration or an explicit directory.
// A non-empty Directory overrides VaultsDir and must be an absolute path.
type VaultSource struct {
	ConfigurationPath string
	Directory         string
}

func (source VaultSource) directory() (string, bool, error) {
	if source.Directory == "" {
		return vaultsDirectory(source.ConfigurationPath)
	}
	if !filepath.IsAbs(source.Directory) {
		return "", false, errors.New("Vaults directory override must be an absolute path")
	}
	return filepath.Clean(source.Directory), false, nil
}

// Get resolves an existing regular vault file by its exact filename stem.
func Get(configurationPath, name string) (string, error) {
	return (VaultSource{ConfigurationPath: configurationPath}).Get(name)
}

// Get resolves an existing vault in the selected directory.
func (source VaultSource) Get(name string) (string, error) {
	if !validVaultName(name) {
		return "", errors.New("Invalid vault name")
	}
	directory, _, err := source.directory()
	if err != nil {
		return "", err
	}
	if err := checkDirectory(directory); err != nil {
		return "", err
	}
	// Match the actual filename, including case, even on case-insensitive filesystems.
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", err
	}
	filename := name + ".json"
	for _, entry := range entries {
		if entry.Name() != filename {
			continue
		}
		vaultPath := filepath.Join(directory, filename)
		info, err := os.Lstat(vaultPath)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("Vault must be a regular file")
		}
		return vaultPath, nil
	}
	return "", fmt.Errorf("Vault %q not found", name)
}

// NewVaultPath resolves a new vault name, creating only the default directory
// when needed. The caller must create the vault exclusively (without overwrite).
func NewVaultPath(configurationPath, name string) (string, error) {
	if !validVaultName(name) {
		return "", errors.New("Invalid vault name")
	}
	directory, isDefault, err := vaultsDirectory(configurationPath)
	if err != nil {
		return "", err
	}
	if isDefault {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return "", err
		}
	}
	if err := checkDirectory(directory); err != nil {
		return "", err
	}
	return filepath.Join(directory, name+".json"), nil
}

// VaultFile identifies a discovered vault by name and path.
type VaultFile struct {
	Name string
	Path string
}

// Vaults lists regular visible .json files in name order. A missing default
// directory is normal before the first vault has been created.
func Vaults(configurationPath string) ([]VaultFile, error) {
	return (VaultSource{ConfigurationPath: configurationPath}).Vaults()
}

// Vaults lists vaults in the selected directory using the same discovery rules.
func (source VaultSource) Vaults() ([]VaultFile, error) {
	return source.discover(false)
}

func VaultNames(configurationPath string) ([]string, error) {
	vaults, err := Vaults(configurationPath)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(vaults))
	for _, vault := range vaults {
		names = append(names, vault.Name)
	}
	return names, nil
}

// VaultPaths is stricter than navigation: an absent directory or an unsafe
// visible .json entry prevents account destruction from skipping a vault.
func VaultPaths(configurationPath string) ([]string, error) {
	vaults, err := (VaultSource{ConfigurationPath: configurationPath}).discover(true)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(vaults))
	for _, vault := range vaults {
		paths = append(paths, vault.Path)
	}
	return paths, nil
}

func (source VaultSource) discover(strict bool) ([]VaultFile, error) {
	directory, isDefault, err := source.directory()
	if err != nil {
		return nil, err
	}
	if err := checkDirectory(directory); err != nil {
		if !strict && isDefault && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var vaults []VaultFile
	for _, entry := range entries {
		filename := entry.Name()
		if strings.HasPrefix(filename, ".") || !strings.HasSuffix(filename, ".json") || entry.IsDir() {
			continue
		}
		name := strings.TrimSuffix(filename, ".json")
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || !validVaultName(name) {
			if strict {
				return nil, fmt.Errorf("Cannot inspect vault entry %s", filename)
			}
			continue
		}
		vaults = append(vaults, VaultFile{Name: name, Path: filepath.Join(directory, filename)})
	}
	sort.Slice(vaults, func(i, j int) bool { return vaults[i].Name < vaults[j].Name })
	return vaults, nil
}

func loadConfiguration(path string) (configuration, error) {
	policy := securefile.ReadPolicy{
		MaxSize:       maxConfigurationSize,
		AllowedMode:   0755,
		InvalidFile:   errors.New("Invalid vault configuration file"),
		ChangedFile:   errors.New("Vault configuration file changed or is too large"),
		OversizedRead: fmt.Errorf("Vault configuration exceeds %d bytes", maxConfigurationSize),
	}
	data, err := policy.Read(path)
	if err != nil {
		return configuration{}, err
	}
	data = bytes.TrimSpace(data)
	var conf configuration
	if len(data) == 0 {
		return configuration{}, errors.New("Empty vault configuration")
	}
	if data[0] != '{' {
		return configuration{}, errors.New("Unsupported configuration format: configure VaultsDir and UsersDir; see the README for migration instructions")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return configuration{}, err
	}
	seen := make(map[string]bool)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return configuration{}, err
		}
		name, ok := key.(string)
		if !ok || (name != "VaultsDir" && name != "UsersDir") || seen[name] {
			return configuration{}, fmt.Errorf("Invalid configuration property %q: configure VaultsDir and UsersDir; see the README for migration instructions", key)
		}
		seen[name] = true
		var value *string
		if err := decoder.Decode(&value); err != nil {
			return configuration{}, err
		}
		if value == nil {
			return configuration{}, fmt.Errorf("%s must be a string", name)
		}
		if name == "VaultsDir" {
			conf.VaultsDir = *value
		} else {
			conf.UsersDir = *value
		}
	}
	if _, err := decoder.Token(); err != nil {
		return configuration{}, err
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		return configuration{}, errors.New("Invalid trailing configuration data")
	}
	if conf.UsersDir != "" && !filepath.IsAbs(conf.UsersDir) {
		return configuration{}, errors.New("UsersDir must be an absolute path")
	}
	if conf.VaultsDir != "" && !filepath.IsAbs(conf.VaultsDir) {
		return configuration{}, errors.New("VaultsDir must be an absolute path")
	}
	return conf, nil
}
