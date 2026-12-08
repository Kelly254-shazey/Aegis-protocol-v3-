//go:build windows

package tun

import (
	"strings"
	"testing"
)

func TestCreateRequiresAbsoluteWintunDLL(t *testing.T) {
	t.Setenv("AEGIS_WINTUN_DLL", "")
	_, err := Create("aegis_test0", 1280)
	if err == nil || !strings.Contains(err.Error(), "absolute trusted Wintun DLL path") {
		t.Fatalf("Create() error = %v, want explicit Wintun DLL configuration error", err)
	}
}

func TestCreateRejectsRelativeWintunDLL(t *testing.T) {
	t.Setenv("AEGIS_WINTUN_DLL", "wintun.dll")
	_, err := Create("aegis_test0", 1280)
	if err == nil || !strings.Contains(err.Error(), "absolute trusted Wintun DLL path") {
		t.Fatalf("Create() error = %v, want absolute DLL path error", err)
	}
}
