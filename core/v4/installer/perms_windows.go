//go:build windows

package installer

import (
	"errors"
	"os"
	"path/filepath"
)

func verifyDirSecurity(clean string, _ bool) error {
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil || resolved != clean {
		return errors.New("deployment directory must exist and contain no symlinks")
	}
	st, err := os.Stat(clean)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("deployment path must be a directory")
	}
	return nil
}

// VerifyExecutableSecurity validates regular non-symlink executable path constraints on Windows.
func VerifyExecutableSecurity(path string, _ bool) error {
	if !filepath.IsAbs(path) {
		return errors.New("executable path must be absolute")
	}
	clean := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil || resolved != clean {
		return errors.New("executable path must not contain symlinks")
	}
	st, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("executable must be a regular file")
	}
	return nil
}

func syncDir(string) error {
	return nil
}
