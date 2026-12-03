//go:build !windows

package securefile

import (
	"fmt"
	"os"
)

// MakePrivateDirectory creates missing private account directories without
// altering existing ones. The caller separately validates the resulting mode.
func MakePrivateDirectory(directory string) error {
	return os.MkdirAll(directory, 0700)
}

// Group access is allowed only when an administrator explicitly opts in by
// configuring a setgid, group-writable users directory (typically 2770).
func PrivateDirectoryMode(directory string) (os.FileMode, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() || info.Mode().Perm()&0007 != 0 {
		return 0, fmt.Errorf("User directory must be private or shared with a trusted group: %s", directory)
	}
	group := info.Mode().Perm() & 0070
	if group == 0 {
		return 0600, nil
	}
	if group != 0070 || info.Mode()&os.ModeSetgid == 0 {
		return 0, fmt.Errorf("Shared user directory must be setgid and group-writable: %s", directory)
	}
	return 0660, nil
}

func validPathPermissions(_ string, info os.FileInfo, allowed os.FileMode) bool {
	return info.Mode().Perm()&^allowed == 0
}

func validOpenPermissions(_ *os.File, info os.FileInfo, allowed os.FileMode) bool {
	return info.Mode().Perm()&^allowed == 0
}
