package user

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

const userFileSuffix = ".json"
const pendingFileSuffix = ".pending.json"

// List returns active usernames in alphabetical order, skipping invalid
// account records. It is intended for discovery, not access management.
func List(directory string) ([]string, error) {
	accounts, err := loadAll(directory, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(accounts))
	for _, account := range accounts {
		names = append(names, account.Username)
	}
	return names, nil
}

// LoadAll returns validated active account records in alphabetical order.
// Unlike List, it fails on any invalid account entry so security-sensitive
// callers cannot silently omit an identity. A missing directory is empty.
func LoadAll(directory string) ([]User, error) {
	return loadAll(directory, true)
}

func loadAll(directory string, strict bool) ([]User, error) {
	names, err := accountNames(directory, false)
	if err != nil {
		return nil, err
	}
	accounts := make([]User, 0, len(names))
	for _, name := range names {
		account, err := Load(directory, name)
		if err != nil {
			if strict {
				return nil, fmt.Errorf("Cannot load user %q: %w", name, err)
			}
			continue
		}
		accounts = append(accounts, account)
	}
	return accounts, nil
}

// ListPending returns usernames with valid pending setup records, including
// expired records. Activation still checks expiry and the setup code.
func ListPending(directory string) ([]string, error) {
	names, err := accountNames(directory, true)
	if err != nil {
		return nil, err
	}
	pending := make([]string, 0, len(names))
	for _, name := range names {
		if _, err := loadPending(directory, name); err == nil {
			pending = append(pending, name)
		}
	}
	return pending, nil
}

// Keep unsafe entries in the candidate set so Load and loadPending can
// validate them. In particular, strict discovery must not skip symlinks.
func accountNames(directory string, pending bool) ([]string, error) {
	if err := checkPrivateDirectory(directory); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filename := entry.Name()
		if strings.HasSuffix(filename, pendingFileSuffix) {
			if pending {
				names = append(names, strings.TrimSuffix(filename, pendingFileSuffix))
			}
		} else if !pending && strings.HasSuffix(filename, userFileSuffix) {
			names = append(names, strings.TrimSuffix(filename, userFileSuffix))
		}
	}
	sort.Strings(names)
	return names, nil
}
