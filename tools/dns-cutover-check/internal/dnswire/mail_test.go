package dnswire

import (
	"bytes"
	"testing"
)

func TestMailRRRoundTrip(t *testing.T) {
	long := string(bytes.Repeat([]byte("a"), 255))
	m := &Msg{
		Header:   Header{ID: 7, Response: true, RecursionDesired: true, RecursionAvailable: true, AuthenticData: true},
		Question: []Question{{Name: "example.com.", Type: TypeTXT, Class: ClassINET}},
		Answer: []RR{
			{Name: "example.com.", Type: TypeMX, TTL: 60, Data: &MX{Preference: 10, Host: "mx1.example.com."}},
			{Name: "example.com.", Type: TypeTXT, TTL: 60, Data: &TXT{Strings: []string{"v=spf1 ", long, ""}}},
			{Name: "_25._tcp.mx1.example.com.", Type: TypeTLSA, TTL: 60, Data: &TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: []byte{1, 2, 3}}},
		},
	}
	w, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unpack(w)
	if err != nil {
		t.Fatal(err)
	}
	if !got.AuthenticData || len(got.Answer) != 3 {
		t.Fatalf("bad round trip: %+v", got)
	}
	if mx := got.Answer[0].Data.(*MX); mx.Preference != 10 || mx.Host != "mx1.example.com." {
		t.Errorf("MX = %v", mx)
	}
	if txt := got.Answer[1].Data.(*TXT); txt.Joined() != "v=spf1 "+long || len(txt.Strings) != 3 {
		t.Errorf("TXT = %v", txt)
	}
	if tl := got.Answer[2].Data.(*TLSA); tl.String() != "3 1 1 010203" {
		t.Errorf("TLSA = %v", tl)
	}
}

func TestMailRRMalformed(t *testing.T) {
	if _, err := readTXT([]byte{5, 'a'}); err == nil {
		t.Error("overrunning TXT accepted")
	}
	if _, err := readTXT(nil); err == nil {
		t.Error("empty TXT accepted")
	}
	if _, err := readTLSA([]byte{3, 1}); err == nil {
		t.Error("short TLSA accepted")
	}
	if _, err := readMX([]byte{0, 1}, 0, 2); err == nil {
		t.Error("short MX accepted")
	}
	if _, err := (&TXT{Strings: []string{string(make([]byte, 256))}}).pack(nil, false); err == nil {
		t.Error("256-octet character-string packed")
	}
}
