//go:build linux

package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	IFF_TUN   = 0x0001
	IFF_NO_PI = 0x1000
)

type ifreq struct {
	ifrName  [16]byte
	ifrFlags int16
	_        [22]byte
}

// ifreqMTU overlays the same struct ifreq union with an int MTU. The kernel
// reads ifr_mtu at offset 16; the total size stays 40 bytes to match ifreq.
type ifreqMTU struct {
	ifrName [16]byte
	ifrMTU  int32
	_       [20]byte
}

// setMTU applies the requested interface MTU with SIOCSIFMTU. The caller must
// already own the interface (TUNSETIFF) and have CAP_NET_ADMIN.
func setMTU(name string, mtu int) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("tun: socket for MTU ioctl: %w", err)
	}
	defer syscall.Close(fd)
	var req ifreqMTU
	copy(req.ifrName[:], name)
	req.ifrMTU = int32(mtu)
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(syscall.SIOCSIFMTU),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		return fmt.Errorf("tun: ioctl SIOCSIFMTU failed: %w", errno)
	}
	return nil
}

type linuxTun struct {
	file *os.File
	name string
	mtu  int
}

// CreateAllocates a new persistent or transient TUN interface on Linux.
func Create(name string, mtu int) (Device, error) {
	file, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: failed to open /dev/net/tun: %w", err)
	}

	var req ifreq
	req.ifrFlags = IFF_TUN | IFF_NO_PI
	copy(req.ifrName[:], []byte(name))

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		file.Fd(),
		uintptr(0x400454ca), // TUNSETIFF
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		file.Close()
		return nil, fmt.Errorf("tun: ioctl TUNSETIFF failed: %w", errno)
	}

	actualName := string(req.ifrName[:])
	for i, b := range req.ifrName {
		if b == 0 {
			actualName = string(req.ifrName[:i])
			break
		}
	}

	if mtu <= 0 {
		mtu = 1280
	}
	if err := setMTU(actualName, mtu); err != nil {
		file.Close()
		return nil, err
	}

	return &linuxTun{
		file: file,
		name: actualName,
		mtu:  mtu,
	}, nil
}

func (t *linuxTun) Read(buf []byte) (int, error) {
	return t.file.Read(buf)
}

func (t *linuxTun) Write(buf []byte) (int, error) {
	return t.file.Write(buf)
}

func (t *linuxTun) Close() error {
	return t.file.Close()
}

func (t *linuxTun) Name() string {
	return t.name
}

func (t *linuxTun) MTU() int {
	return t.mtu
}
