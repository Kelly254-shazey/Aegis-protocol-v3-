//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Wintun driver and DLL must be obtained and installed separately by the
// operator. This package does not implement the WireGuard protocol. The path
// must name a trusted, architecture-matched DLL; signature verification and
// distribution are not provided by this code.
const wintunCapacity = 0x400000
const errorNoMoreItems syscall.Errno = 259

type windowsTun struct {
	mu                                           sync.RWMutex
	dll                                          *windows.DLL
	adapter, session, readEvent                  windows.Handle
	receive, release, allocate, send, end, close *windows.Proc
	name                                         string
	mtu                                          int
	closed                                       bool
}

func Create(name string, mtu int) (Device, error) {
	if name == "" {
		return nil, errors.New("tun: adapter name required")
	}
	if mtu <= 0 {
		mtu = 1280
	}
	dllPath := os.Getenv("AEGIS_WINTUN_DLL")
	if dllPath == "" || !filepath.IsAbs(dllPath) {
		return nil, errors.New("tun: set AEGIS_WINTUN_DLL to an absolute trusted Wintun DLL path")
	}
	dll, err := windows.LoadDLL(dllPath)
	if err != nil {
		return nil, fmt.Errorf("tun: load Wintun: %w", err)
	}
	proc := func(name string) (*windows.Proc, error) { return dll.FindProc(name) }
	create, err := proc("WintunCreateAdapter")
	if err != nil {
		dll.Release()
		return nil, err
	}
	start, err := proc("WintunStartSession")
	if err != nil {
		dll.Release()
		return nil, err
	}
	wait, err := proc("WintunGetReadWaitEvent")
	if err != nil {
		dll.Release()
		return nil, err
	}
	receive, err := proc("WintunReceivePacket")
	if err != nil {
		dll.Release()
		return nil, err
	}
	release, err := proc("WintunReleaseReceivePacket")
	if err != nil {
		dll.Release()
		return nil, err
	}
	allocate, err := proc("WintunAllocateSendPacket")
	if err != nil {
		dll.Release()
		return nil, err
	}
	send, err := proc("WintunSendPacket")
	if err != nil {
		dll.Release()
		return nil, err
	}
	end, err := proc("WintunEndSession")
	if err != nil {
		dll.Release()
		return nil, err
	}
	closeAdapter, err := proc("WintunCloseAdapter")
	if err != nil {
		dll.Release()
		return nil, err
	}
	adapterName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		dll.Release()
		return nil, err
	}
	adapterType, _ := windows.UTF16PtrFromString("Aegis")
	a, _, callErr := create.Call(uintptr(unsafe.Pointer(adapterName)), uintptr(unsafe.Pointer(adapterType)), 0)
	if a == 0 {
		dll.Release()
		return nil, fmt.Errorf("tun: create adapter: %w", callErr)
	}
	session, _, callErr := start.Call(a, wintunCapacity)
	if session == 0 {
		closeAdapter.Call(a)
		dll.Release()
		return nil, fmt.Errorf("tun: start session: %w", callErr)
	}
	event, _, callErr := wait.Call(session)
	if event == 0 {
		end.Call(session)
		closeAdapter.Call(a)
		dll.Release()
		return nil, fmt.Errorf("tun: get read event: %w", callErr)
	}
	return &windowsTun{dll: dll, adapter: windows.Handle(a), session: windows.Handle(session), readEvent: windows.Handle(event), receive: receive, release: release, allocate: allocate, send: send, end: end, close: closeAdapter, name: name, mtu: mtu}, nil
}
func (t *windowsTun) Read(buf []byte) (int, error) {
	for {
		t.mu.RLock()
		if t.closed {
			t.mu.RUnlock()
			return 0, ErrTunClosed
		}
		var size uint32
		p, _, err := t.receive.Call(uintptr(t.session), uintptr(unsafe.Pointer(&size)))
		if p != 0 {
			if uint64(size) > uint64(len(buf)) {
				t.release.Call(uintptr(t.session), p)
				t.mu.RUnlock()
				return 0, io.ErrShortBuffer
			}
			packet := make([]byte, int(size))
			var copied uintptr
			copyErr := windows.ReadProcessMemory(windows.CurrentProcess(), p, &packet[0], uintptr(size), &copied)
			if copyErr != nil {
				t.release.Call(uintptr(t.session), p)
				t.mu.RUnlock()
				return 0, fmt.Errorf("tun: copy received packet: %w", copyErr)
			}
			if copied != uintptr(size) {
				t.release.Call(uintptr(t.session), p)
				t.mu.RUnlock()
				return 0, io.ErrUnexpectedEOF
			}
			n := copy(buf, packet)
			t.release.Call(uintptr(t.session), p)
			runtime.KeepAlive(packet)
			t.mu.RUnlock()
			return n, nil
		}
		if !errors.Is(err, errorNoMoreItems) {
			t.mu.RUnlock()
			return 0, fmt.Errorf("tun: receive: %w", err)
		}
		// Keep the session alive while waiting; the finite wait allows Close to
		// acquire the lock even when no packet is available.
		result, waitErr := windows.WaitForSingleObject(t.readEvent, 200)
		t.mu.RUnlock()
		if waitErr != nil {
			return 0, fmt.Errorf("tun: wait: %w", waitErr)
		}
		if result != windows.WAIT_OBJECT_0 && result != uint32(windows.WAIT_TIMEOUT) {
			return 0, fmt.Errorf("tun: unexpected wait result %d", result)
		}
	}
}
func (t *windowsTun) Write(buf []byte) (int, error) {
	if len(buf) == 0 || len(buf) > 65535 {
		return 0, errors.New("tun: invalid packet length")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return 0, ErrTunClosed
	}
	p, _, err := t.allocate.Call(uintptr(t.session), uintptr(len(buf)))
	if p == 0 {
		return 0, fmt.Errorf("tun: allocate packet: %w", err)
	}
	packet := append([]byte(nil), buf...)
	var written uintptr
	copyErr := windows.WriteProcessMemory(windows.CurrentProcess(), p, &packet[0], uintptr(len(packet)), &written)
	if copyErr != nil {
		return 0, fmt.Errorf("tun: copy outbound packet: %w", copyErr)
	}
	if written != uintptr(len(packet)) {
		return 0, io.ErrUnexpectedEOF
	}
	t.send.Call(uintptr(t.session), p)
	runtime.KeepAlive(packet)
	return len(buf), nil
}
func (t *windowsTun) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	t.end.Call(uintptr(t.session))
	t.close.Call(uintptr(t.adapter))
	return t.dll.Release()
}
func (t *windowsTun) Name() string { return t.name }
func (t *windowsTun) MTU() int     { return t.mtu }
