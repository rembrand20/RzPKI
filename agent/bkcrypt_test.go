package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"strings"
	"testing"
)

func TestBackupCode(t *testing.T) {
	code, sec := newBackupCode()
	if !strings.HasPrefix(code, "RZB1-") || len(strings.Split(code, "-")) != 12 {
		t.Fatalf("vorm: %s", code)
	}
	got, err := parseBackupCode(strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if err != nil || !bytes.Equal(got, sec) {
		t.Fatalf("terug lezen: %v", err)
	}
	bad := []byte(code)
	if bad[6] == 'A' {
		bad[6] = 'B'
	} else {
		bad[6] = 'A'
	}
	if _, err := parseBackupCode(string(bad)); err == nil {
		t.Fatal("tikfout niet herkend")
	}
}

func mkBackup(t *testing.T, pub *bkPub, big []byte) []byte {
	var out bytes.Buffer
	w, err := newBkWriter(&out, pub, bkHeader{Type: "db", Entries: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = w.entry("a", func(x io.Writer) error { _, e := x.Write([]byte("hallo")); return e })
	_ = w.entry("b", func(x io.Writer) error { _, e := x.Write(big); return e })
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestBackupRoundtrip(t *testing.T) {
	_, sec := newBackupCode()
	k, _ := bkKeys(sec)
	big := make([]byte, 3*bkChunk+12345)
	_, _ = rand.Read(big)
	data := mkBackup(t, k.pub, big)
	r, err := openBk(bytes.NewReader(data), k)
	if err != nil {
		t.Fatal(err)
	}
	n, a, _ := r.next()
	ab, _ := io.ReadAll(a)
	if n != "a" || string(ab) != "hallo" {
		t.Fatalf("item a: %s %q", n, ab)
	}
	n, b, _ := r.next()
	bb, err := io.ReadAll(b)
	if n != "b" || err != nil || !bytes.Equal(bb, big) {
		t.Fatalf("item b: %v", err)
	}
	if n, _, err := r.next(); n != "" || err != nil {
		t.Fatalf("einde: %q %v", n, err)
	}
	// verkeerde code
	_, sec2 := newBackupCode()
	k2, _ := bkKeys(sec2)
	if _, err := openBk(bytes.NewReader(data), k2); err == nil || !strings.Contains(err.Error(), "hoort niet") {
		t.Fatalf("verkeerde code: %v", err)
	}
	// afgekapt
	r, _ = openBk(bytes.NewReader(data[:len(data)-100]), k)
	if r != nil {
		if _, err := r.verifyAll(); err == nil {
			t.Fatal("afgekapt niet herkend")
		}
	}
	// zonder laatste blok (precies op een blokgrens afgekapt)
	// gewijzigde byte midden in
	mod := append([]byte{}, data...)
	mod[len(mod)/2] ^= 1
	if r, err := openBk(bytes.NewReader(mod), k); err == nil {
		if _, err := r.verifyAll(); err == nil {
			t.Fatal("wijziging niet herkend")
		}
	}
	// gewijzigde kop (label) moet ook falen
	mod = bytes.Replace(append([]byte{}, data...), []byte(`"type":"db"`), []byte(`"type":"xx"`), 1)
	if r, err := openBk(bytes.NewReader(mod), k); err == nil {
		if _, err := r.verifyAll(); err == nil {
			t.Fatal("kopwijziging niet herkend")
		}
	}
}
