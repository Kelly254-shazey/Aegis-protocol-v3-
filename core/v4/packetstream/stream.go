// Package packetstream transports IP packets over an already authenticated TLS
// stream. It is not CONNECT-IP. It provides no routing, discovery or firewall.
package packetstream

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const MaxPacket = 65535

var ErrFrame = errors.New("packetstream: invalid frame")

// Stream is a length-prefixed packet stream. One reader is supported; writes
// are serialized. Underlying TLS connection ownership remains with caller.
type Stream struct {
	rw io.ReadWriter
	mu sync.Mutex
}

func New(rw io.ReadWriter) *Stream { return &Stream{rw: rw} }

// Close closes the underlying reader/writer when it also implements io.Closer.
func (s *Stream) Close() error {
	if c, ok := s.rw.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (s *Stream) ReadPacket() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(s.rw, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n == 0 {
		return nil, ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(s.rw, b); err != nil {
		return nil, err
	}
	return b, nil
}
func (s *Stream) WritePacket(b []byte) error {
	if len(b) == 0 || len(b) > MaxPacket {
		return ErrFrame
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(b)))
	if err := writeAll(s.rw, h[:]); err != nil {
		return err
	}
	return writeAll(s.rw, b)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return fmt.Errorf("packetstream: invalid write count")
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
