package packetstream

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type partial struct{ bytes.Buffer }

func (p *partial) Write(b []byte) (int, error) {
	if len(b) > 2 {
		b = b[:2]
	}
	return p.Buffer.Write(b)
}
func TestRoundTrip(t *testing.T) {
	b := &partial{}
	s := New(b)
	if err := s.WritePacket([]byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadPacket()
	if err != nil || !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatalf("%v %v", got, err)
	}
}
func TestInvalidFrames(t *testing.T) {
	for _, b := range [][]byte{nil, {0, 0}, {0, 3, 1}} {
		s := New(bytes.NewBuffer(b))
		_, e := s.ReadPacket()
		if e == nil {
			t.Fatalf("accepted %x", b)
		}
	}
	if e := New(&bytes.Buffer{}).WritePacket(nil); !errors.Is(e, ErrFrame) {
		t.Fatal(e)
	}
	if e := New(&bytes.Buffer{}).WritePacket(make([]byte, MaxPacket+1)); !errors.Is(e, ErrFrame) {
		t.Fatal(e)
	}
}

type noProgress struct{}

func (noProgress) Write([]byte) (int, error) { return 0, nil }
func (noProgress) Read([]byte) (int, error)  { return 0, io.EOF }
func TestNoProgress(t *testing.T) {
	if e := New(noProgress{}).WritePacket([]byte{1}); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal(e)
	}
}
func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = New(bytes.NewBuffer(b)).ReadPacket() })
}
