package storage

import (
	"github.com/jarmo/secrets/crypto"
	"github.com/jarmo/secrets/user"
)

// AssociateUsername grants an active account access using its public identity.
// The acting key must already have access; the target's password is not needed.
func AssociateUsername(vaultPath string, privateKey *crypto.IdentityPrivateKey, usersDirectory, username string) error {
	record, err := user.Load(usersDirectory, username)
	if err != nil {
		return err
	}
	return AssociateUserForUser(vaultPath, privateKey, record.Identity)
}

// MembershipReport records skipped account candidates and, on successful
// recovery only, the number of unknown vault recipients removed.
type MembershipReport struct {
	SkippedAccounts []user.DiscoveryIssue
	UnknownRemoved  int
}

func ListUsersForUser(vaultPath, usersDirectory string, privateKey *crypto.IdentityPrivateKey) ([]crypto.VaultUser, error) {
	users, _, err := ListUsersForUserWithReport(vaultPath, usersDirectory, privateKey)
	return users, err
}

func ListUsersForUserWithReport(vaultPath, usersDirectory string, privateKey *crypto.IdentityPrivateKey) ([]crypto.VaultUser, MembershipReport, error) {
	shared, err := loadUserVault(vaultPath)
	if err != nil {
		return nil, MembershipReport{}, err
	}
	identities, report, err := loadNamedIdentities(usersDirectory)
	if err != nil {
		return nil, report, err
	}
	users, err := crypto.ListSharedUsersForUser(privateKey, shared, identities)
	return users, report, err
}

func RemoveUserForUser(vaultPath, usersDirectory, username string, privateKey *crypto.IdentityPrivateKey) error {
	_, err := RemoveUserForUserWithReport(vaultPath, usersDirectory, username, privateKey, false)
	return err
}

// RemoveUserForUserWithReport keeps strict recipient resolution unless
// removeUnknown is explicitly true. An empty username in recovery mode removes
// only unresolved recipients. It never silently removes the last recipient.
func RemoveUserForUserWithReport(vaultPath, usersDirectory, username string, privateKey *crypto.IdentityPrivateKey, removeUnknown bool) (MembershipReport, error) {
	var report MembershipReport
	if username != "" || !removeUnknown {
		canonical, err := user.NormalizeUsername(username)
		if err != nil {
			return report, err
		}
		username = canonical
	}
	err := updateVault(vaultPath, func(shared crypto.Shared) (crypto.Shared, error) {
		identities, scanned, err := loadNamedIdentities(usersDirectory)
		report = scanned
		if err != nil {
			return crypto.Shared{}, err
		}
		if removeUnknown {
			updated, count, err := crypto.RemoveSharedIdentityAndUnknownForUser(privateKey, shared, username, identities)
			report.UnknownRemoved = count
			return updated, err
		}
		return crypto.RemoveSharedIdentityForUser(privateKey, shared, username, identities)
	})
	if err != nil {
		report.UnknownRemoved = 0
	}
	return report, err
}

func loadNamedIdentities(directory string) ([]crypto.NamedIdentity, MembershipReport, error) {
	accounts, issues, err := user.ScanAccounts(directory)
	report := MembershipReport{SkippedAccounts: issues}
	if err != nil {
		return nil, report, err
	}
	identities := make([]crypto.NamedIdentity, 0, len(accounts))
	for _, account := range accounts {
		identities = append(identities, crypto.NamedIdentity{Username: account.Username, Identity: account.Identity})
	}
	return identities, report, nil
}
