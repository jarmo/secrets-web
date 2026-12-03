package securefile

import (
	"fmt"
	"os"
	"path/filepath"
)

// WriteExclusive creates a new file without replacing an existing entry.
// exactMode opts out of umask filtering for the account file permission policy.
func WriteExclusive(path string, data []byte, mode os.FileMode, exactMode bool) error {
	return writeExclusive(path, data, mode, exactMode, false)
}

// WriteExclusivePrivate verifies the account permission policy before writing.
func WriteExclusivePrivate(path string, data []byte, mode os.FileMode) error {
	return writeExclusive(path, data, mode, true, true)
}

func writeExclusive(path string, data []byte, mode os.FileMode, exactMode, private bool) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := writeAndClose(file, data, mode, exactMode, private); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// Replace writes and synchronizes a temporary file in the destination directory
// before renaming it over the destination. Callers must validate the destination
// and serialize writers where necessary. Rename does not follow a destination
// symlink. The supplied mode is applied exactly, independent of umask.
func Replace(path string, data []byte, mode os.FileMode, temporaryPattern string) error {
	return replace(path, data, mode, temporaryPattern, false)
}

// ReplacePrivate verifies the temporary account file before it receives data.
func ReplacePrivate(path string, data []byte, mode os.FileMode, temporaryPattern string) error {
	return replace(path, data, mode, temporaryPattern, true)
}

func replace(path string, data []byte, mode os.FileMode, temporaryPattern string, private bool) error {
	file, err := os.CreateTemp(filepath.Dir(path), temporaryPattern)
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := writeAndClose(file, data, mode, true, private); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func writeAndClose(file *os.File, data []byte, mode os.FileMode, exactMode, private bool) (err error) {
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	if exactMode {
		if err := file.Chmod(mode); err != nil {
			return err
		}
	}
	if private {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !validOpenPermissions(file, info, mode) {
			return fmt.Errorf("Unsafe account file permissions: %s", file.Name())
		}
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}
