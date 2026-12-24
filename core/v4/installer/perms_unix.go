//go:build !windows

package installer

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func verifyDirSecurity(clean string, requireRoot bool) error {
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil || resolved != clean {
		return errors.New("deployment directory must exist and its path must not contain symlinks")
	}
	st, err := os.Stat(clean)
	if err != nil {
		return err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("deployment directory must be private (0700)")
	}
	if requireRoot && stat.Uid != 0 {
		return errors.New("deployment directory must be root-owned")
	}
	for parent := filepath.Dir(clean); ; parent = filepath.Dir(parent) {
		s, err := os.Stat(parent)
		if err != nil {
			return err
		}
		t, ok := s.Sys().(*syscall.Stat_t)
		if !ok || s.Mode().Perm()&0022 != 0 {
			return errors.New("every ancestor must not be group/world writable")
		}
		if requireRoot && t.Uid != 0 {
			return errors.New("every ancestor must be root-owned")
		}
		if parent == "/" {
			break
		}
	}
	return nil
}

// VerifyExecutableSecurity ensures a privileged health executable and its parent
// directories are non-symlinked, regular, root-owned, and non-writable by group/other.
func VerifyExecutableSecurity(path string, requireRoot bool) error {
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
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return errors.New("executable must be a regular file not writable by group or others")
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (requireRoot && stat.Uid != 0) {
		return errors.New("executable must be owned by root")
	}
	for parent := filepath.Dir(clean); ; parent = filepath.Dir(parent) {
		s, err := os.Stat(parent)
		if err != nil {
			return err
		}
		t, ok := s.Sys().(*syscall.Stat_t)
		if !ok || s.Mode().Perm()&0022 != 0 || (requireRoot && t.Uid != 0) {
			return errors.New("executable ancestor directory has unsafe ownership or permissions")
		}
		if parent == "/" {
			break
		}
	}
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
