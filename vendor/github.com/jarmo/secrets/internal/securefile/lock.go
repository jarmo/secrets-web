package securefile

import (
	"errors"
	"os"
	"time"
)

// FileLock owns the same descriptor that was checked and locked. Closing it
// releases the OS lock without removing the persistent sidecar inode.
type FileLock struct{ file *os.File }

func (lock *FileLock) Unlock() error { return lock.file.Close() }

func Lock(path string, mode os.FileMode, kind string) (*FileLock, error) {
	lockPath := path + ".lock"
	// Open without following the final symlink and never reopen by pathname
	// after validation. Exclusive creation preserves existing permissions.
	file, err := openLockFile(lockPath, mode)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			file.Close()
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New(kind + " lock must be a regular file")
	}
	for i := 0; i < 5; i++ {
		acquired, err := tryLockFile(file)
		if err != nil {
			return nil, err
		}
		if acquired {
			// Detect a sidecar replaced while opening or waiting. A directory writer
			// can still unlink a lock after acquisition; directories must be trusted.
			current, err := os.Lstat(lockPath)
			if err != nil {
				return nil, err
			}
			if !current.Mode().IsRegular() || !os.SameFile(info, current) {
				return nil, errors.New(kind + " lock file changed while acquiring lock")
			}
			success = true
			return &FileLock{file: file}, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errors.New("Failed to lock " + path)
}
