package updateverify

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSequenceState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "sequence.json")
	s, err := LoadSequence(path, "aegis", "linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	s.Sequence = 7
	if err = RecordSequence(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSequence(path, "aegis", "linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Sequence != 7 {
		t.Fatalf("sequence = %d", loaded.Sequence)
	}
	lower := loaded
	lower.Sequence = 6
	if err = RecordSequence(path, lower); err == nil {
		t.Fatal("sequence rollback accepted")
	}
	if err = os.WriteFile(path+".lock", []byte("locked"), 0600); err != nil {
		t.Fatal(err)
	}
	higher := loaded
	higher.Sequence = 8
	if err = RecordSequence(path, higher); err == nil {
		t.Fatal("concurrent state write accepted")
	}
	if err = os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("state permissions too broad: %o", info.Mode().Perm())
	}
	if _, err = LoadSequence(path, "aegis", "windows-amd64"); err == nil {
		t.Fatal("accepted cross-platform state")
	}
}
