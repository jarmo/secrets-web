//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package securefile

import (
	"errors"
	"os"
	"syscall"
)

func openLockFile(path string, mode os.FileMode) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	// Bound retries if another process repeatedly creates/removes the sidecar.
	for i := 0; i < 5; i++ {
		fd, err := syscall.Open(path, flags|syscall.O_CREAT|syscall.O_EXCL, uint32(mode.Perm()))
		if err == nil {
			file := os.NewFile(uintptr(fd), path)
			// Only change permissions on a newly created inode, including under umask.
			if err := file.Chmod(mode); err != nil {
				file.Close()
				return nil, err
			}
			return file, nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, &os.PathError{Op: "open lock", Path: path, Err: err}
		}
		fd, err = syscall.Open(path, flags, 0)
		if err == nil {
			return os.NewFile(uintptr(fd), path), nil
		}
		if !errors.Is(err, syscall.ENOENT) {
			return nil, &os.PathError{Op: "open lock", Path: path, Err: err}
		}
	}
	return nil, errors.New("Lock file changed while opening")
}

func tryLockFile(file *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return false, nil
		}
		return err == nil, err
	}
}
