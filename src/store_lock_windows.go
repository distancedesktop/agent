//go:build windows

package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func lockDeviceStore(path string) (*deviceStoreLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	// The lock file itself must not be openable by other local users. Otherwise
	// anyone who inherits access from a permissive config directory can hold its
	// byte-range lock and stall every device-store read or write.
	if err := restrictTokenFile(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	overlapped := &windows.Overlapped{}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, overlapped); err != nil {
		f.Close()
		return nil, err
	}
	return &deviceStoreLock{file: f}, nil
}

func (l *deviceStoreLock) unlock() error {
	overlapped := &windows.Overlapped{}
	lockErr := windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, overlapped)
	closeErr := l.file.Close()
	if lockErr != nil {
		return lockErr
	}
	return closeErr
}
