// Package bridge connects a packet-oriented device to an authenticated stream.
// The caller owns authentication, configuration, routes and firewall policy.
package bridge

import (
	"fmt"
	"io"
	"net"

	"aegis-core/homepolicy"
	"aegis-core/v4/packetstream"
)

type Role uint8

const (
	Client Role = iota
	Home
)

// PacketTransport moves whole IP packets between peers. Implementations may
// use a reliable byte stream or a message-oriented datagram transport; packet
// boundaries must be preserved, one reader and writer may run concurrently, and
// Close must be safe concurrently and unblock pending reads/writes.
type PacketTransport interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close() error
}

// Run owns conn and device and closes both on the first error. One connection
// represents exactly one authorized allocation; it is not a multi-session
// router. Packet filtering is defense in depth, not a firewall.
func Run(conn net.Conn, device io.ReadWriteCloser, policy homepolicy.Policy, role Role) error {
	if conn == nil {
		return fmt.Errorf("bridge: invalid configuration")
	}
	return RunTransport(packetstream.New(conn), device, policy, role)
}

// RunTransport forwards packets over any PacketTransport. It owns and closes
// both transport and device on exit. The transport must preserve packet
// boundaries and support one concurrent reader and writer.
func RunTransport(transport PacketTransport, device io.ReadWriteCloser, policy homepolicy.Policy, role Role) error {
	if transport == nil || device == nil || (role != Client && role != Home) || len(policy.AllowedSources) == 0 {
		return fmt.Errorf("bridge: invalid configuration")
	}
	defer transport.Close()
	defer device.Close()
	done := make(chan error, 2)
	go func() {
		buf := make([]byte, packetstream.MaxPacket)
		for {
			n, err := device.Read(buf)
			if err != nil {
				done <- fmt.Errorf("device read: %w", err)
				return
			}
			if n == 0 {
				done <- io.ErrNoProgress
				return
			}
			pkt := buf[:n]
			if role == Client {
				err = policy.Admit(pkt)
			} else {
				err = policy.AdmitReturn(pkt)
			}
			if err != nil {
				continue
			}
			if err = transport.WritePacket(pkt); err != nil {
				done <- fmt.Errorf("stream write: %w", err)
				return
			}
		}
	}()
	go func() {
		for {
			pkt, err := transport.ReadPacket()
			if err != nil {
				done <- fmt.Errorf("stream read: %w", err)
				return
			}
			if role == Home {
				err = policy.Admit(pkt)
			} else {
				err = policy.AdmitReturn(pkt)
			}
			if err != nil {
				continue
			}
			n, err := device.Write(pkt)
			if err != nil {
				done <- fmt.Errorf("device write: %w", err)
				return
			}
			if n != len(pkt) {
				done <- io.ErrShortWrite
				return
			}
		}
	}()
	return <-done
}
