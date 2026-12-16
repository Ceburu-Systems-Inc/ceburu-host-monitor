//go:build linux || darwin || freebsd

package discovery

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func lockRegistry(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = privateRegistryFile(path); err != nil {
		file.Close()
		return nil, err
	}
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("registry busy: %w", err)
	}
	return func() { unix.Flock(int(file.Fd()), unix.LOCK_UN); file.Close() }, nil
}

func privateRegistryFile(path string) error { return os.Chmod(path, 0600) }
