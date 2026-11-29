package securefile

import (
	"os"
	"path/filepath"
)

// WriteExclusive creates a new file without replacing an existing entry.
// exactMode opts out of umask filtering for the account file permission policy.
func WriteExclusive(path string, data []byte, mode os.FileMode, exactMode bool) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := writeAndClose(file, data, mode, exactMode); err != nil {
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
	file, err := os.CreateTemp(filepath.Dir(path), temporaryPattern)
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := writeAndClose(file, data, mode, true); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func writeAndClose(file *os.File, data []byte, mode os.FileMode, exactMode bool) (err error) {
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
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}
