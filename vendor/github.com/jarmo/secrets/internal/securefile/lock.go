package securefile

import (
	"errors"
	"os"
	"time"

	"github.com/juju/fslock"
)

func Lock(path string, mode os.FileMode, kind string) (*fslock.Lock, error) {
	// Lock a stable sidecar inode: data files are replaced atomically by rename.
	// Locking the data inode itself would no longer serialize later writers.
	lockPath := path + ".lock"
	if err := prepareLock(lockPath, mode, kind); err != nil {
		return nil, err
	}
	lock := fslock.New(lockPath)
	for i := 0; i < 5; i++ {
		err := lock.TryLock()
		if err == nil {
			return lock, nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	return nil, errors.New("Failed to lock " + path)
}

func prepareLock(lockPath string, mode os.FileMode, kind string) error {
	for {
		info, err := os.Lstat(lockPath)
		if os.IsNotExist(err) {
			file, err := os.OpenFile(lockPath, os.O_RDONLY|os.O_CREATE|os.O_EXCL, mode)
			if os.IsExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			defer file.Close()
			return file.Chmod(mode)
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New(kind + " lock must be a regular file")
		}
		return nil
	}
}
