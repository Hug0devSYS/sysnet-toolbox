package sshkey_test

import (
	"math/rand"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshtest"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Server-controlled bytes (host key blobs, certificates, signatures,
// KEXINIT) must never crash the scanner: mutate valid inputs and parse.
func TestMutationsDoNotPanic(t *testing.T) {
	ca := sshtest.GenKey(t, "p256#ca")
	seeds := [][]byte{
		sshtest.MakeCert(t, sshtest.GenKey(t, "ed25519"), ca, sshtest.CertOptions{Principals: []string{"a", "b"}}),
		sshtest.MakeCert(t, sshtest.GenKey(t, "rsa2048"), sshtest.GenKey(t, "ed25519#ca"), sshtest.CertOptions{}),
	}
	for _, k := range []string{"ed25519", "rsa2048", "p384"} {
		b, _ := sshkey.Marshal(sshtest.GenKey(t, k).Public())
		seeds = append(seeds, b)
	}
	ki := (&sshwire.KexInit{KexAlgos: []string{"a", "b"}, HostKeyAlgos: []string{"c"}}).Marshal()
	rng := rand.New(rand.NewSource(1))
	n := 20000
	if testing.Short() {
		n = 2000
	}
	for i := 0; i < n; i++ {
		seed := seeds[rng.Intn(len(seeds))]
		m := append([]byte(nil), seed...)
		for j := rng.Intn(4) + 1; j > 0; j-- {
			switch rng.Intn(4) {
			case 0:
				m[rng.Intn(len(m))] ^= byte(1 << rng.Intn(8))
			case 1:
				m[rng.Intn(len(m))] = 0xff
			case 2:
				m = m[:rng.Intn(len(m))+1]
			case 3:
				p := rng.Intn(len(m))
				m = append(m[:p], append([]byte{byte(rng.Intn(256)), 0, 0, 0}, m[p:]...)...)
			}
		}
		if k, err := sshkey.Parse(m); err == nil {
			_ = k.Fingerprint()
			_ = sshkey.Verify(k, "", []byte("h"), m)
		}
		km := append([]byte(nil), ki...)
		km[rng.Intn(len(km))] ^= byte(rng.Intn(256))
		_, _ = sshwire.ParseKexInit(km)
	}
}
