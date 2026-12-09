package kex

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

func TestClientServerAgree(t *testing.T) {
	tr := Transcript{ClientIdent: "SSH-2.0-c", ServerIdent: "SSH-2.0-s", ClientKexInit: []byte{20, 1}, ServerKexInit: []byte{20, 2}}
	hostKey := []byte("host key blob")
	for _, name := range Preferred {
		t.Run(name, func(t *testing.T) {
			c, err := NewClient(name)
			if err != nil {
				t.Fatal(err)
			}
			pub, h, err := ServerExchange(name, tr, hostKey, c.InitPayload())
			if err != nil {
				t.Fatal(err)
			}
			reply := (&sshwire.Writer{}).Byte(sshwire.MsgKexReply31).String(hostKey).Raw(pub).String([]byte("sig")).Bytes()
			r, err := c.Finish(tr, reply)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(r.H, h) {
				t.Fatal("client and server exchange hashes differ")
			}
			if !bytes.Equal(r.HostKey, hostKey) || string(r.Signature) != "sig" {
				t.Fatal("reply fields")
			}
			// A different transcript must change H.
			tr2 := tr
			tr2.ServerIdent = "SSH-2.0-other"
			r2, err := c.Finish(tr2, reply)
			if err != nil || bytes.Equal(r2.H, h) {
				t.Fatal("transcript not bound into H")
			}
		})
	}
}

func TestPrimes(t *testing.T) {
	for name, bits := range map[string]int{
		"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha256": 2048,
		"diffie-hellman-group16-sha512": 4096, "diffie-hellman-group18-sha512": 8192,
	} {
		p := methods[name].p
		if p.BitLen() != bits || !p.ProbablyPrime(4) {
			t.Errorf("%s: %d bits, prime=%v", name, p.BitLen(), p.ProbablyPrime(4))
		}
		// Safe prime: (p-1)/2 is prime as well.
		q := new(big.Int).Rsh(p, 1)
		if bits <= 2048 && !q.ProbablyPrime(2) {
			t.Errorf("%s: not a safe prime", name)
		}
	}
	if PrimeBits("curve25519-sha256") != 0 || PrimeBits("diffie-hellman-group14-sha1") != 2048 {
		t.Fatal("PrimeBits")
	}
}

func TestRejectsInvalidServerValues(t *testing.T) {
	tr := Transcript{}
	c, _ := NewClient("diffie-hellman-group14-sha256")
	p := methods["diffie-hellman-group14-sha256"].p
	for _, f := range []*big.Int{big.NewInt(1), big.NewInt(0), new(big.Int).Sub(p, big.NewInt(1)), p} {
		reply := (&sshwire.Writer{}).Byte(31).Str("k").MPInt(f).Str("s").Bytes()
		if _, err := c.Finish(tr, reply); err == nil {
			t.Errorf("f=%v accepted", f)
		}
	}
	x, _ := NewClient("curve25519-sha256")
	reply := (&sshwire.Writer{}).Byte(31).Str("k").String(make([]byte, 32)).Str("s").Bytes()
	if _, err := x.Finish(tr, reply); err == nil {
		t.Error("all-zero X25519 point accepted")
	}
	reply = (&sshwire.Writer{}).Byte(31).Str("k").String(make([]byte, 5)).Str("s").Bytes()
	if _, err := x.Finish(tr, reply); err == nil {
		t.Error("short X25519 point accepted")
	}
	n, _ := NewClient("ecdh-sha2-nistp256")
	reply = (&sshwire.Writer{}).Byte(31).Str("k").String(append([]byte{4}, make([]byte, 64)...)).Str("s").Bytes()
	if _, err := n.Finish(tr, reply); err == nil {
		t.Error("point not on the curve accepted")
	}
	if _, err := n.Finish(tr, []byte{30}); err == nil {
		t.Error("wrong message accepted")
	}
	if _, err := n.Finish(tr, []byte{31, 0, 0}); err == nil {
		t.Error("truncated reply accepted")
	}
	if _, err := NewClient("sntrup761x25519-sha512"); err == nil {
		t.Error("unsupported method accepted")
	}
}
