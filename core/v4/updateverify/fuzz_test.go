package updateverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func FuzzVerify(f *testing.F) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"payload":"","signature":""}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	now := time.Unix(1700000000, 0)
	f.Fuzz(func(t *testing.T, envelope []byte) {
		_, _ = Verify(envelope, pub, "aegis", "linux", 1, now)
	})
}

func FuzzDecodeStrict(f *testing.F) {
	f.Add([]byte(`{"a":1}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Add([]byte(`{"a":1} trailing`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out map[string]any
		_ = decodeStrict(data, &out)
	})
}
