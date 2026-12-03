// Package securefile provides shared file I/O for vaults, configuration and
// account records. Callers retain their own size and permission policies.
package securefile

import (
	"io"
	"os"
)

// ReadPolicy defines the file restrictions and caller-specific errors.
// AllowedMode is a mask of permitted permission bits (0777 for no restriction).
// Windows maps private account and read-only configuration policies to ACL checks.
// OversizedFile defaults to InvalidFile; OversizedRead defaults to OversizedFile.
type ReadPolicy struct {
	MaxSize       int64
	AllowedMode   os.FileMode
	InvalidFile   error
	OversizedFile error
	ChangedFile   error
	OversizedRead error
}

// Inspect checks metadata without opening the file, including rejecting
// symbolic links and non-regular files.
func (policy ReadPolicy) Inspect(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !validPathPermissions(path, info, policy.AllowedMode) {
		return nil, policy.InvalidFile
	}
	if info.Size() > policy.MaxSize {
		if policy.OversizedFile != nil {
			return nil, policy.OversizedFile
		}
		return nil, policy.InvalidFile
	}
	return info, nil
}

// Read verifies that the opened descriptor refers to the inspected file and
// bounds the read even if the file grows after the metadata checks.
func (policy ReadPolicy) Read(path string) ([]byte, error) {
	before, err := policy.Inspect(path)
	if err != nil {
		return nil, err
	}
	return policy.readInspected(path, before)
}

func (policy ReadPolicy) readInspected(path string, before os.FileInfo) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !validOpenPermissions(file, opened, policy.AllowedMode) || !os.SameFile(before, opened) || opened.Size() > policy.MaxSize {
		return nil, policy.ChangedFile
	}
	return policy.readBounded(file)
}

func (policy ReadPolicy) readBounded(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, policy.MaxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > policy.MaxSize {
		if policy.OversizedRead != nil {
			return nil, policy.OversizedRead
		}
		if policy.OversizedFile != nil {
			return nil, policy.OversizedFile
		}
		return nil, policy.InvalidFile
	}
	return data, nil
}
