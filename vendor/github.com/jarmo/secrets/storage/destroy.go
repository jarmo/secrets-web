package storage

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

func DestroyUser(vaultPaths []string, usersDirectory, username string, actingKey *crypto.IdentityPrivateKey) error {
	_, err := DestroyUserWithReport(vaultPaths, usersDirectory, username, actingKey)
	return err
}

// DestroyUserWithReport preserves strict preflight for actual vault members,
// reporting unrelated invalid account candidates once across all vaults.
func DestroyUserWithReport(vaultPaths []string, usersDirectory, username string, actingKey *crypto.IdentityPrivateKey) (MembershipReport, error) {
	var report MembershipReport
	seen := make(map[string]bool)
	collect := func(scanned MembershipReport) {
		for _, issue := range scanned.SkippedAccounts {
			if !seen[issue.Filename] {
				report.SkippedAccounts = append(report.SkippedAccounts, issue)
				seen[issue.Filename] = true
			}
		}
	}
	if len(vaultPaths) == 0 {
		return report, errors.New("No configured vaults to verify user access against")
	}
	if actingKey == nil {
		return report, errors.New("User authentication is required")
	}
	record, err := user.Load(usersDirectory, username)
	if err != nil {
		return report, err
	}
	username = record.Username
	public, err := record.Identity.ParsePublicKey()
	if err != nil {
		return report, err
	}
	if actingKey.PublicKey().SameClassicalIdentity(public) {
		return report, errors.New("A user cannot destroy their own account")
	}

	var affectedVaults []string
	checked := make(map[string]bool)
	for _, vaultPath := range vaultPaths {
		absolutePath, err := filepath.Abs(vaultPath)
		if err != nil {
			return report, err
		}
		if checked[absolutePath] {
			continue
		}
		checked[absolutePath] = true
		users, scanned, err := ListUsersForUserWithReport(absolutePath, usersDirectory, actingKey)
		collect(scanned)
		if err != nil {
			return report, fmt.Errorf("Cannot inspect vault %s: %w", absolutePath, err)
		}
		found := false
		remainingUsers := 0
		for _, vaultUser := range users {
			if vaultUser.Name == username {
				found = true
			} else {
				remainingUsers++
			}
		}
		if found {
			if remainingUsers == 0 {
				return report, fmt.Errorf("Cannot destroy the last user of vault %s", absolutePath)
			}
			affectedVaults = append(affectedVaults, absolutePath)
		}
	}

	for _, vaultPath := range affectedVaults {
		scanned, err := RemoveUserForUserWithReport(vaultPath, usersDirectory, username, actingKey, false)
		collect(scanned)
		if err != nil {
			return report, fmt.Errorf("Cannot remove user from vault %s: %w", vaultPath, err)
		}
	}
	return report, user.Destroy(usersDirectory, username)
}
