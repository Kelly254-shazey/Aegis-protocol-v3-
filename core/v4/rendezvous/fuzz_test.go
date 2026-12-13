package rendezvous

import (
	"bytes"
	"testing"
	"time"
)

func FuzzBrokerAuthenticate(f *testing.F) {
	broker, err := NewBroker(bytes.Repeat([]byte{0x42}, 32), time.Second)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	zeroV1 := make([]byte, requestLen)
	zeroV2 := make([]byte, requestLenV2)
	f.Add(zeroV1)
	f.Add(zeroV2)
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _ = broker.authenticate(raw, now)
	})
}

func FuzzCheckSecret(f *testing.F) {
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{1}, 32))
	f.Fuzz(func(t *testing.T, secret []byte) {
		_ = CheckSecret(secret)
	})
}
