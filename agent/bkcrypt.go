package main

// Versleutelde backups (.rzbak) met een herstelcode.
//
// De herstelcode (32 willekeurige bytes + 2 bytes controle, base32 in groepjes van 5) is het enige
// geheim. Daaruit volgen een ML-KEM-1024- en een X25519-sleutelpaar. Op de server staat alleen de
// publieke sleutel (backup.pub), zodat geplande backups kunnen draaien zonder dat er iets geheims op
// de server staat. Elke backup krijgt een eigen AES-256-GCM-sleutel uit beide gedeelde geheimen
// (HKDF-SHA256): zolang één van de twee algoritmes standhoudt, blijft de backup dicht.
//
// Bestand:  "RZBAK\x01" | u32 kopLengte | kop (JSON, leesbaar: type, datum, versie, vingerafdruk)
//           | ML-KEM-ciphertext (1568) | efemere X25519-sleutel (32) | blokken
// Blok:     u32 lengte | AES-GCM(1 MiB klare tekst); nonce = teller (8) | 0 0 0 | laatste-vlag.
//           De kop is als AAD aan elk blok gebonden; een afgekapt bestand wordt herkend.
// Inhoud:   gzip-stroom van items: 'E' u16 naamlengte naam {u32 n, n bytes}* u32 0 ... 'Z'.

import (
	"bufio"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const (
	bkMagic   = "RZBAK\x01"
	bkChunk   = 1 << 20
	bkFrame   = 64 << 10
	bkCodePfx = "RZB1"
	bkSalt    = "rzpki-backup-v1"
)

var bkB32 = base32.NewEncoding("ABCDEFGHJKLMNPQRSTUVWXYZ23456789").WithPadding(base32.NoPadding)

type bkPub struct {
	ek  *mlkem.EncapsulationKey1024
	x   *ecdh.PublicKey
	raw []byte
}

type bkPriv struct {
	dk  *mlkem.DecapsulationKey1024
	x   *ecdh.PrivateKey
	pub *bkPub
}

// newBackupCode maakt een nieuwe herstelcode, bijv. RZB1-ABCDE-…(11 groepjes).
func newBackupCode() (string, []byte) {
	sec := make([]byte, 32)
	_, _ = rand.Read(sec)
	return formatCode(sec), sec
}

func formatCode(sec []byte) string {
	sum := sha256.Sum256(sec)
	s := bkB32.EncodeToString(append(append([]byte{}, sec...), sum[:2]...))
	parts := []string{bkCodePfx}
	for i := 0; i < len(s); i += 5 {
		parts = append(parts, s[i:min(i+5, len(s))])
	}
	return strings.Join(parts, "-")
}

// parseBackupCode accepteert de herstelcode (spaties, streepjes en kleine letters mogen) of 64 hex-tekens.
func parseBackupCode(code string) ([]byte, error) {
	c := strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, code))
	if len(c) == 64 {
		if b, err := hex.DecodeString(c); err == nil {
			return b, nil
		}
	}
	c = strings.TrimPrefix(c, bkCodePfx)
	if len(c) != 55 {
		return nil, fail("de herstelcode is niet compleet (verwacht 11 groepjes van 5 tekens)")
	}
	b, err := bkB32.DecodeString(c)
	if err != nil || len(b) != 34 {
		return nil, fail("de herstelcode bevat ongeldige tekens")
	}
	sum := sha256.Sum256(b[:32])
	if subtle.ConstantTimeCompare(sum[:2], b[32:]) != 1 {
		return nil, fail("de herstelcode klopt niet (tikfout?)")
	}
	return b[:32], nil
}

func bkKeys(sec []byte) (*bkPriv, error) {
	seed, err := hkdf.Key(sha256.New, sec, []byte(bkSalt), "mlkem1024", mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, err
	}
	xs, err := hkdf.Key(sha256.New, sec, []byte(bkSalt), "x25519", 32)
	if err != nil {
		return nil, err
	}
	xk, err := ecdh.X25519().NewPrivateKey(xs)
	if err != nil {
		return nil, err
	}
	ek := dk.EncapsulationKey()
	raw := append(append([]byte{}, ek.Bytes()...), xk.PublicKey().Bytes()...)
	return &bkPriv{dk: dk, x: xk, pub: &bkPub{ek: ek, x: xk.PublicKey(), raw: raw}}, nil
}

func bkParsePub(b []byte) (*bkPub, error) {
	if len(b) != mlkem.EncapsulationKeySize1024+32 {
		return nil, fail("backup-sleutel heeft een ongeldige lengte")
	}
	ek, err := mlkem.NewEncapsulationKey1024(b[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(b[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, err
	}
	return &bkPub{ek: ek, x: x, raw: append([]byte{}, b...)}, nil
}

func bkFingerprint(raw []byte) string {
	s := sha256.Sum256(raw)
	h := hex.EncodeToString(s[:10])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20]
}

func bkKey(ssM, ssX, ct, eph, recip []byte) ([]byte, error) {
	info := bkSalt + "|" + string(ct) + string(eph) + string(recip)
	return hkdf.Key(sha256.New, append(append([]byte{}, ssM...), ssX...), nil, info, 32)
}

// ------------------------------------------------------------------ kop
type bkHeader struct {
	Format  int      `json:"format"`
	Type    string   `json:"type"` // full | db
	Created int64    `json:"created"`
	Label   string   `json:"label,omitempty"`
	Version string   `json:"version,omitempty"`
	Host    string   `json:"host,omitempty"`
	FP      string   `json:"fp"`
	Entries []string `json:"entries"`
}

func encodeHeader(h bkHeader) []byte {
	j, _ := json.Marshal(h)
	b := make([]byte, 0, len(bkMagic)+4+len(j))
	b = append(b, bkMagic...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(j)))
	return append(b, j...)
}

// readBkHeader leest alleen de (onversleutelde) kop; daarvoor is geen herstelcode nodig.
func readBkHeader(r io.Reader) (bkHeader, []byte, error) {
	var h bkHeader
	pre := make([]byte, len(bkMagic)+4)
	if _, err := io.ReadFull(r, pre); err != nil || string(pre[:len(bkMagic)]) != bkMagic {
		return h, nil, fail("geen Rz//PKI-backup (.rzbak)")
	}
	n := binary.BigEndian.Uint32(pre[len(bkMagic):])
	if n > 64<<10 {
		return h, nil, fail("backup-kop is beschadigd")
	}
	j := make([]byte, n)
	if _, err := io.ReadFull(r, j); err != nil {
		return h, nil, fail("backup is afgekapt")
	}
	if err := json.Unmarshal(j, &h); err != nil || h.Format != 1 {
		return h, nil, fail("onbekend backupformaat (gemaakt met een nieuwere versie?)")
	}
	return h, append(pre, j...), nil
}

// ------------------------------------------------------------------ versleutelen in blokken
type sealWriter struct {
	w    io.Writer
	aead cipher.AEAD
	aad  []byte
	buf  []byte
	ctr  uint64
}

func (s *sealWriter) nonce(last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n, s.ctr)
	if last {
		n[11] = 1
	}
	return n
}

func (s *sealWriter) flush(p []byte, last bool) error {
	ct := s.aead.Seal(nil, s.nonce(last), p, s.aad)
	s.ctr++
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := s.w.Write(l[:]); err != nil {
		return err
	}
	_, err := s.w.Write(ct)
	return err
}

func (s *sealWriter) Write(p []byte) (int, error) {
	s.buf = append(s.buf, p...)
	for len(s.buf) > bkChunk {
		if err := s.flush(s.buf[:bkChunk], false); err != nil {
			return 0, err
		}
		s.buf = append(s.buf[:0], s.buf[bkChunk:]...)
	}
	return len(p), nil
}

func (s *sealWriter) Close() error { return s.flush(s.buf, true) }

type openReader struct {
	r    io.Reader
	aead cipher.AEAD
	aad  []byte
	buf  []byte
	ctr  uint64
	done bool
}

func (o *openReader) Read(p []byte) (int, error) {
	for len(o.buf) == 0 {
		if o.done {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(o.r, l[:]); err != nil {
			return 0, fail("backup is afgekapt")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n < 16 || n > bkChunk+16 {
			return 0, fail("backup is beschadigd")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(o.r, ct); err != nil {
			return 0, fail("backup is afgekapt")
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce, o.ctr)
		pt, err := o.aead.Open(nil, nonce, ct, o.aad)
		if err != nil {
			nonce[11] = 1
			if pt, err = o.aead.Open(nil, nonce, ct, o.aad); err != nil {
				return 0, fail("backup is beschadigd of aangepast (controle mislukt bij blok %d)", o.ctr)
			}
			o.done = true
			var extra [1]byte
			if k, _ := o.r.Read(extra[:]); k > 0 {
				return 0, fail("backup bevat onverwachte data na het einde")
			}
		}
		o.ctr++
		o.buf = pt
	}
	n := copy(p, o.buf)
	o.buf = o.buf[n:]
	return n, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// ------------------------------------------------------------------ schrijven
type bkWriter struct {
	sw *sealWriter
	gz *gzip.Writer
}

func newBkWriter(out io.Writer, pub *bkPub, h bkHeader) (*bkWriter, error) {
	h.Format = 1
	h.FP = bkFingerprint(pub.raw)
	head := encodeHeader(h)
	ssM, ct := pub.ek.Encapsulate()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssX, err := eph.ECDH(pub.x)
	if err != nil {
		return nil, err
	}
	key, err := bkKey(ssM, ssX, ct, eph.PublicKey().Bytes(), pub.raw)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	aad := sha256.Sum256(head)
	for _, p := range [][]byte{head, ct, eph.PublicKey().Bytes()} {
		if _, err := out.Write(p); err != nil {
			return nil, err
		}
	}
	sw := &sealWriter{w: out, aead: aead, aad: aad[:]}
	gz, _ := gzip.NewWriterLevel(sw, gzip.BestSpeed)
	return &bkWriter{sw: sw, gz: gz}, nil
}

type frameWriter struct {
	w   io.Writer
	buf []byte
}

func (f *frameWriter) out(p []byte) error {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(p)))
	if _, err := f.w.Write(l[:]); err != nil {
		return err
	}
	_, err := f.w.Write(p)
	return err
}

func (f *frameWriter) Write(p []byte) (int, error) {
	f.buf = append(f.buf, p...)
	for len(f.buf) >= bkFrame {
		if err := f.out(f.buf[:bkFrame]); err != nil {
			return 0, err
		}
		f.buf = append(f.buf[:0], f.buf[bkFrame:]...)
	}
	return len(p), nil
}

func (f *frameWriter) close() error {
	if len(f.buf) > 0 {
		if err := f.out(f.buf); err != nil {
			return err
		}
	}
	_, err := f.w.Write([]byte{0, 0, 0, 0})
	return err
}

func (b *bkWriter) entry(name string, fill func(w io.Writer) error) error {
	hdr := []byte{'E', 0, 0}
	binary.BigEndian.PutUint16(hdr[1:], uint16(len(name)))
	if _, err := b.gz.Write(append(hdr, name...)); err != nil {
		return err
	}
	fw := &frameWriter{w: b.gz}
	if err := fill(fw); err != nil {
		return err
	}
	return fw.close()
}

func (b *bkWriter) close() error {
	if _, err := b.gz.Write([]byte{'Z'}); err != nil {
		return err
	}
	if err := b.gz.Close(); err != nil {
		return err
	}
	return b.sw.Close()
}

// ------------------------------------------------------------------ lezen
type bkReader struct {
	H   bkHeader
	in  *bufio.Reader
	cur *frameReader
}

type frameReader struct {
	r    *bufio.Reader
	left uint32
	end  bool
}

func (f *frameReader) Read(p []byte) (int, error) {
	for f.left == 0 {
		if f.end {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(f.r, l[:]); err != nil {
			return 0, err
		}
		f.left = binary.BigEndian.Uint32(l[:])
		if f.left == 0 {
			f.end = true
			return 0, io.EOF
		}
		if f.left > bkFrame {
			return 0, fail("backup-inhoud is beschadigd")
		}
	}
	if uint32(len(p)) > f.left {
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= uint32(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func openBk(r io.Reader, priv *bkPriv) (*bkReader, error) {
	h, head, err := readBkHeader(r)
	if err != nil {
		return nil, err
	}
	if h.FP != bkFingerprint(priv.pub.raw) {
		return nil, fail("deze herstelcode hoort niet bij deze backup (backup-sleutel %s)", h.FP)
	}
	ct := make([]byte, mlkem.CiphertextSize1024)
	eph := make([]byte, 32)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, fail("backup is afgekapt")
	}
	if _, err := io.ReadFull(r, eph); err != nil {
		return nil, fail("backup is afgekapt")
	}
	ssM, err := priv.dk.Decapsulate(ct)
	if err != nil {
		return nil, fail("backup is beschadigd")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(eph)
	if err != nil {
		return nil, fail("backup is beschadigd")
	}
	ssX, err := priv.x.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	key, err := bkKey(ssM, ssX, ct, eph, priv.pub.raw)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	aad := sha256.Sum256(head)
	gz, err := gzip.NewReader(&openReader{r: r, aead: aead, aad: aad[:]})
	if err != nil {
		var ae apiErr
		if errors.As(err, &ae) {
			return nil, err
		}
		return nil, fail("backup-inhoud is beschadigd")
	}
	return &bkReader{H: h, in: bufio.NewReaderSize(gz, 256<<10)}, nil
}

// next geeft het volgende item; "" aan het einde. Het vorige item wordt eerst uitgelezen.
func (b *bkReader) next() (string, io.Reader, error) {
	if b.cur != nil {
		if _, err := io.Copy(io.Discard, b.cur); err != nil {
			return "", nil, err
		}
		b.cur = nil
	}
	t, err := b.in.ReadByte()
	if err != nil {
		return "", nil, fail("backup-inhoud is afgekapt")
	}
	if t == 'Z' {
		if _, err := b.in.ReadByte(); err != io.EOF {
			return "", nil, fail("backup-inhoud is beschadigd")
		}
		return "", nil, nil
	}
	if t != 'E' {
		return "", nil, fail("backup-inhoud is beschadigd")
	}
	var l [2]byte
	if _, err := io.ReadFull(b.in, l[:]); err != nil {
		return "", nil, fail("backup-inhoud is afgekapt")
	}
	name := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(b.in, name); err != nil {
		return "", nil, fail("backup-inhoud is afgekapt")
	}
	b.cur = &frameReader{r: b.in}
	return string(name), b.cur, nil
}

// verifyAll leest de hele backup en controleert elk blok; geeft de items met hun grootte.
func (b *bkReader) verifyAll() (map[string]int64, error) {
	sizes := map[string]int64{}
	for {
		name, r, err := b.next()
		if err != nil {
			return nil, err
		}
		if name == "" {
			return sizes, nil
		}
		n, err := io.Copy(io.Discard, r)
		if err != nil {
			return nil, err
		}
		sizes[name] = n
	}
}
