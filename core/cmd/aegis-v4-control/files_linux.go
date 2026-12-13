//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func readPrivateFile(p string) ([]byte, error) {
	fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "secret")
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || s.Uid != uint32(os.Geteuid()) || st.Size() > 1<<20 {
		return nil, errors.New("secret must be private, regular and owned by current user")
	}
	return os.ReadFile("/proc/self/fd/" + fmt.Sprint(fd))
}

func lockStateFile(path string) (func(), error) {
	lock, e := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		lock.Close()
		return nil, errors.New("identity state already locked")
	}
	return func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}, nil
}
