//go:build !linux

package main

import (
	"errors"
	"io"
	"os"
)

func readPrivateFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, errors.New("secret must be a regular file within size limit")
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func lockStateFile(path string) (func(), error) {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.New("identity state already locked")
	}
	_ = f.Close()
	return func() { _ = os.Remove(lockPath) }, nil
}
