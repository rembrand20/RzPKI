// rzpki-vault: versleutelt de root CA-data in rust met hybride post-quantum cryptografie.
//
// Sleutelpaar: ML-KEM-1024 (FIPS 203) + X25519. Bij elke versleuteling worden twee gedeelde
// geheimen gemaakt (ML-KEM-encapsulatie en een efemere X25519-uitwisseling) en via HKDF-SHA256
// gecombineerd tot een AES-256-GCM-sleutel. Zolang één van beide algoritmes standhoudt, blijft
// de data veilig.
//
// De publieke sleutel staat in de vault (versleutelen kan dus zonder privésleutel); de privésleutel
// krijgt de beheerder één keer te zien en wordt nergens opgeslagen.
//
// Mappen (env): RZPKI_CA_DIR (platte root-data, tmpfs, standaard /ca),
//
//	RZPKI_VAULT_DIR (persistent volume, standaard /vault).
//
// Commando's (sleutels altijd via stdin, nooit als argument):
//
//	info              JSON-status van vault en platte data
//	keygen            nieuw sleutelpaar (publiek -> vault.pub.pending); stdout: JSON {key, fingerprint}
//	check             stdin: privésleutel; controleert tegen pending of actieve publieke sleutel
//	commit            stdin: privésleutel (moet bij pending horen); versleutelt, controleert door te
//	                  ontsleutelen, en maakt de nieuwe sleutel actief. Verwijdert oude platte data in de vault.
//	seal              versleutelt de platte data met de actieve publieke sleutel
//	verify-archive    controleert of het archief leesbaar is en bij de actieve sleutel hoort (zonder privésleutel)
//	open              stdin: privésleutel; ontsleutelt de vault naar RZPKI_CA_DIR
//	discard           laat een nog niet gecontroleerde nieuwe sleutel vervallen
//	migrate           kopieert een oude, onversleutelde root uit de vault naar RZPKI_CA_DIR
//
// Sleutelkluis van het portal (zelfde cryptografie, eigen sleuteltype; JSON via stdin/stdout):
//
//	kv-keygen         nieuw kluis-sleutelpaar; stdout: {key, pub, fingerprint} (niets op schijf)
//	kv-check          {key, pub}: controleert dat de privésleutel bij de publieke sleutel hoort
//	kv-seal           {pub, items[]}: versleutelt elk item met de publieke sleutel
//	kv-open           {key, pub, items[]}: ontsleutelt; null voor items die niet te openen zijn
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	keyMagic   = "RZK1" // privésleutel: magic || ML-KEM-seed(64) || X25519-priv(32)
	pubMagic   = "RZP1" // publieke sleutel: magic || ML-KEM-ek(1568) || X25519-pub(32)
	vaultMagic = "RZV1" // archief: magic || ML-KEM-ct(1568) || efemere X25519-pub(32) || nonce(12) || AES-GCM
	pemType    = "RZPKI VAULT KEY"
	kdfInfo    = "rzpki-root-vault-v1"

	seedLen = mlkem.SeedSize                 // 64
	ekLen   = mlkem.EncapsulationKeySize1024 // 1568
	ctLen   = mlkem.CiphertextSize1024       // 1568
	xLen    = 32
	nonceLn = 12
	pubLen  = len(pubMagic) + ekLen + xLen
	keyLen  = len(keyMagic) + seedLen + xLen
	hdrLen  = len(vaultMagic) + ctLen + xLen + nonceLn

	// bestand in de CA-map dat aantoont dat er een root is
	rootKeyRel = "private/root.key.pem"
)

var (
	caDir    = envOr("RZPKI_CA_DIR", "/ca")
	vaultDir = envOr("RZPKI_VAULT_DIR", "/vault")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func vpath(n string) string { return filepath.Join(vaultDir, n) }

// archiveDir: map in het volume met vervangen roots (zie cmdArchive)
const archiveDir = "archive"

// ------------------------------------------------------------------ profielen
// Hetzelfde sleutelformaat wordt gebruikt voor de root-vault en voor de sleutelkluis van het portal
// (privésleutels van certificaten). Elk profiel heeft een eigen PEM-type, archief-magic en HKDF-info,
// zodat een root-sleutel nooit als kluissleutel werkt (of andersom).
type profile struct {
	pemType, sealMagic, info, title, lost string
}

var (
	rootProf = profile{pemType, vaultMagic, kdfInfo, "root-vault sleutel",
		"kan de root CA nooit meer worden aangezet."}
	kvProf = profile{"RZPKI KEYVAULT KEY", "RZS1", "rzpki-keyvault-v1", "sleutelkluis-sleutel (voor de privésleutels van certificaten)",
		"kan een beheerder de opgeslagen privésleutels niet meer herstellen."}
)

// ------------------------------------------------------------------ sleutels
type privKey struct {
	dk *mlkem.DecapsulationKey1024
	x  *ecdh.PrivateKey
}

func (k *privKey) pubBytes() []byte {
	b := append([]byte(pubMagic), k.dk.EncapsulationKey().Bytes()...)
	return append(b, k.x.PublicKey().Bytes()...)
}

type pubKey struct {
	ek  *mlkem.EncapsulationKey1024
	x   *ecdh.PublicKey
	raw []byte
}

func parsePub(b []byte) (*pubKey, error) {
	if len(b) != pubLen || string(b[:4]) != pubMagic {
		return nil, errors.New("publieke vault-sleutel is beschadigd")
	}
	ek, err := mlkem.NewEncapsulationKey1024(b[4 : 4+ekLen])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(b[4+ekLen:])
	if err != nil {
		return nil, err
	}
	return &pubKey{ek: ek, x: x, raw: b}, nil
}

func readPub(name string) (*pubKey, error) {
	b, err := os.ReadFile(vpath(name))
	if err != nil {
		return nil, err
	}
	return parsePub(b)
}

// fingerprint: eerste 20 bytes van SHA-256 over de publieke sleutel, in groepjes van 4 hex-tekens.
func fingerprint(pub []byte) string {
	s := sha256.Sum256(pub)
	h := strings.ToUpper(hex.EncodeToString(s[:20]))
	var p []string
	for i := 0; i < len(h); i += 4 {
		p = append(p, h[i:i+4])
	}
	return strings.Join(p, "-")
}

func encodePriv(k *privKey) string { return encodePrivP(rootProf, k) }

func encodePrivP(pr profile, k *privKey) string {
	raw := append([]byte(keyMagic), k.dk.Bytes()...)
	raw = append(raw, k.x.Bytes()...)
	fp := fingerprint(k.pubBytes())
	var b strings.Builder
	fmt.Fprintf(&b, "# Rz//PKI %s\n# ML-KEM-1024 + X25519, hybride post-quantum\n", pr.title)
	fmt.Fprintf(&b, "# Vingerafdruk: %s\n", fp)
	fmt.Fprintf(&b, "# Aangemaakt:   %s\n", time.Now().UTC().Format(time.RFC3339))
	b.WriteString("# Bewaar dit bestand op minimaal twee veilige plekken. Zonder deze sleutel\n")
	fmt.Fprintf(&b, "# %s Rz//PKI bewaart hem niet.\n", pr.lost)
	b.Write(pem.EncodeToMemory(&pem.Block{Type: pr.pemType, Bytes: raw}))
	return b.String()
}

func parsePriv(text []byte) (*privKey, error) { return parsePrivP(rootProf, text) }

func parsePrivP(pr profile, text []byte) (*privKey, error) {
	// zoek het PEM-blok; commentaarregels ervoor worden overgeslagen
	rest := text
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if pr.pemType == kvProf.pemType && strings.Contains(string(text), "BEGIN "+rootProf.pemType) {
				return nil, errors.New("dit is de root-sleutel, niet de sleutel van de sleutelkluis")
			}
			if pr.pemType == rootProf.pemType && strings.Contains(string(text), "BEGIN "+kvProf.pemType) {
				return nil, errors.New("dit is de sleutel van de sleutelkluis, niet de root-sleutel")
			}
			return nil, fmt.Errorf("geen Rz//PKI-sleutel gevonden (verwacht '-----BEGIN %s-----')", pr.pemType)
		}
		if blk.Type != pr.pemType {
			continue
		}
		if len(blk.Bytes) != keyLen || string(blk.Bytes[:4]) != keyMagic {
			return nil, errors.New("vault-sleutel is beschadigd of onvolledig")
		}
		dk, err := mlkem.NewDecapsulationKey1024(blk.Bytes[4 : 4+seedLen])
		if err != nil {
			return nil, err
		}
		x, err := ecdh.X25519().NewPrivateKey(blk.Bytes[4+seedLen:])
		if err != nil {
			return nil, err
		}
		return &privKey{dk: dk, x: x}, nil
	}
}

func readPrivStdin() (*privKey, error) {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return nil, err
	}
	return parsePriv(b)
}

// ------------------------------------------------------------------ versleutelen
func kek(info string, ssM, ssX, ct, eph, recipX, ek []byte) ([]byte, error) {
	secret := append(append([]byte{}, ssM...), ssX...)
	ekHash := sha256.Sum256(ek)
	info += string(ct) + string(eph) + string(recipX) + string(ekHash[:])
	return hkdf.Key(sha256.New, secret, nil, info, 32)
}

func encrypt(pub *pubKey, plain []byte) ([]byte, error) { return encryptP(rootProf, pub, plain) }

func encryptP(pr profile, pub *pubKey, plain []byte) ([]byte, error) {
	ssM, ct := pub.ek.Encapsulate()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssX, err := eph.ECDH(pub.x)
	if err != nil {
		return nil, err
	}
	key, err := kek(pr.info, ssM, ssX, ct, eph.PublicKey().Bytes(), pub.x.Bytes(), pub.ek.Bytes())
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLn)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	hdr := append([]byte(pr.sealMagic), ct...)
	hdr = append(hdr, eph.PublicKey().Bytes()...)
	hdr = append(hdr, nonce...)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	return gcm.Seal(hdr, nonce, plain, hdr), nil
}

func decrypt(k *privKey, data []byte) ([]byte, error) { return decryptP(rootProf, k, data) }

func decryptP(pr profile, k *privKey, data []byte) ([]byte, error) {
	if len(data) < hdrLen+16 || string(data[:4]) != pr.sealMagic {
		return nil, errors.New("versleutelde gegevens zijn beschadigd")
	}
	ct := data[4 : 4+ctLen]
	ephB := data[4+ctLen : 4+ctLen+xLen]
	nonce := data[4+ctLen+xLen : hdrLen]
	ssM, err := k.dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().NewPublicKey(ephB)
	if err != nil {
		return nil, err
	}
	ssX, err := k.x.ECDH(eph)
	if err != nil {
		return nil, err
	}
	key, err := kek(pr.info, ssM, ssX, ct, ephB, k.x.PublicKey().Bytes(), k.dk.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	plain, err := gcm.Open(nil, nonce, data[hdrLen:], data[:hdrLen])
	if err != nil {
		return nil, errors.New("ontsleutelen mislukt: verkeerde sleutel of beschadigd archief")
	}
	return plain, nil
}

// ------------------------------------------------------------------ archief (tar.gz)
func packDir(dir string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsDir() && !info.Mode().IsRegular() {
			return nil // geen links of speciale bestanden
		}
		h, _ := tar.FileInfoHeader(info, "")
		h.Name = filepath.ToSlash(rel)
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := io.Copy(tw, f); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// unpack schrijft naar dir; met dryRun wordt alleen gecontroleerd of het archief compleet is.
func unpack(data []byte, dir string, dryRun bool) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	hasKey := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if name == "." || filepath.IsAbs(name) || strings.HasPrefix(name, "..") {
			return fmt.Errorf("ongeldig pad in archief: %s", h.Name)
		}
		if filepath.ToSlash(name) == rootKeyRel {
			hasKey = true
		}
		if dryRun {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return err
			}
			continue
		}
		dst := filepath.Join(dir, name)
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, mode|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
			if err := os.Chmod(dst, mode); err != nil {
				return err
			}
		}
	}
	if !hasKey {
		return errors.New("archief bevat geen root-sleutel")
	}
	return nil
}

// ------------------------------------------------------------------ bestanden
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func plainPresent() bool { return exists(filepath.Join(caDir, rootKeyRel)) }

// oude (onversleutelde) root-layout direct in het volume
func legacyPresent() bool { return exists(vpath(rootKeyRel)) }

func sealWith(pub *pubKey) ([]byte, error) {
	if !plainPresent() {
		return nil, errors.New("er is geen geopende root om te versleutelen")
	}
	plain, err := packDir(caDir)
	if err != nil {
		return nil, err
	}
	return encrypt(pub, plain)
}

// ------------------------------------------------------------------ commando's
func cmdInfo() (any, error) {
	out := map[string]any{"vault": exists(vpath("root.vault")), "plain": plainPresent(), "legacy": legacyPresent(),
		"pending": exists(vpath("vault.pub.pending"))}
	if p, err := readPub("vault.pub"); err == nil {
		out["fingerprint"] = fingerprint(p.raw)
	}
	if p, err := readPub("vault.pub.pending"); err == nil {
		out["pending_fingerprint"] = fingerprint(p.raw)
	}
	if st, err := os.Stat(vpath("root.vault")); err == nil {
		out["sealed_at"] = st.ModTime().Unix()
		out["size"] = st.Size()
	}
	return out, nil
}

func cmdKeygen() (any, error) {
	if !plainPresent() {
		return nil, errors.New("een nieuwe sleutel kan alleen als de root geopend is")
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &privKey{dk: dk, x: x}
	if err := writeAtomic(vpath("vault.pub.pending"), k.pubBytes(), 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"key": encodePriv(k), "fingerprint": fingerprint(k.pubBytes())}, nil
}

func cmdCheck() (any, error) {
	k, err := readPrivStdin()
	if err != nil {
		return nil, err
	}
	pb := k.pubBytes()
	for _, n := range []string{"vault.pub.pending", "vault.pub"} {
		if p, err := readPub(n); err == nil && subtle.ConstantTimeCompare(p.raw, pb) == 1 {
			return map[string]any{"fingerprint": fingerprint(pb), "matches": strings.TrimPrefix(n, "vault.pub.")}, nil
		}
	}
	return nil, fmt.Errorf("deze sleutel (%s) hoort niet bij deze root", fingerprint(pb))
}

func cmdCommit() (any, error) {
	k, err := readPrivStdin()
	if err != nil {
		return nil, err
	}
	pend, err := readPub("vault.pub.pending")
	if err != nil {
		return nil, errors.New("er wacht geen nieuwe sleutel op controle")
	}
	if subtle.ConstantTimeCompare(pend.raw, k.pubBytes()) != 1 {
		return nil, fmt.Errorf("dit is niet de sleutel die net is aangemaakt (verwacht %s, gekregen %s)",
			fingerprint(pend.raw), fingerprint(k.pubBytes()))
	}
	sealed, err := sealWith(pend)
	if err != nil {
		return nil, err
	}
	// echte proef: ontsleutelen met de opgegeven sleutel en het archief controleren
	plain, err := decrypt(k, sealed)
	if err != nil {
		return nil, err
	}
	if err := unpack(plain, "", true); err != nil {
		return nil, fmt.Errorf("controle van het archief mislukt: %v", err)
	}
	if err := writeAtomic(vpath("root.vault"), sealed, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(vpath("vault.pub.pending"), vpath("vault.pub")); err != nil {
		return nil, err
	}
	removeLegacy()
	return cmdInfo()
}

// removeLegacy verwijdert de oude onversleutelde root uit het volume (na een geslaagde versleuteling).
func removeLegacy() {
	entries, _ := os.ReadDir(vaultDir)
	for _, e := range entries {
		switch e.Name() {
		case "root.vault", "vault.pub", "vault.pub.pending", archiveDir:
			continue
		}
		p := vpath(e.Name())
		if !e.IsDir() {
			// eerst overschrijven; op SSD/CoW-opslag is dat geen garantie, maar het helpt op gewone schijven
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
					_, _ = f.Write(make([]byte, st.Size()))
					_ = f.Sync()
					f.Close()
				}
			}
		}
		_ = os.RemoveAll(p)
	}
}

func cmdSeal() (any, error) {
	pub, err := readPub("vault.pub")
	if err != nil {
		return nil, errors.New("er is nog geen actieve vault-sleutel")
	}
	sealed, err := sealWith(pub)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(vpath("root.vault"), sealed, 0o600); err != nil {
		return nil, err
	}
	return cmdInfo()
}

// verify-archive: zonder privésleutel kan alleen de structuur gecontroleerd worden, en dat het
// archief na het schrijven byte-voor-byte gelijk is aan wat versleuteld werd (geen half bestand).
func cmdVerifyArchive() (any, error) {
	b, err := os.ReadFile(vpath("root.vault"))
	if err != nil {
		return nil, errors.New("geen versleuteld archief gevonden")
	}
	if len(b) < hdrLen+16 || string(b[:4]) != vaultMagic {
		return nil, errors.New("versleuteld archief is beschadigd")
	}
	if _, err := readPub("vault.pub"); err != nil {
		return nil, errors.New("publieke vault-sleutel ontbreekt of is beschadigd")
	}
	return cmdInfo()
}

// discard: een nieuwe, nog niet gecontroleerde sleutel laten vervallen (de actieve blijft).
func cmdDiscard() (any, error) {
	if err := os.Remove(vpath("vault.pub.pending")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return cmdInfo()
}

func cmdOpen() (any, error) {
	k, err := readPrivStdin()
	if err != nil {
		return nil, err
	}
	pub, err := readPub("vault.pub")
	if err != nil {
		return nil, errors.New("er is geen versleutelde root")
	}
	if subtle.ConstantTimeCompare(pub.raw, k.pubBytes()) != 1 {
		return nil, fmt.Errorf("verkeerde sleutel: deze root verwacht %s, je gaf %s", fingerprint(pub.raw), fingerprint(k.pubBytes()))
	}
	if plainPresent() {
		return cmdInfo() // al geopend
	}
	data, err := os.ReadFile(vpath("root.vault"))
	if err != nil {
		return nil, err
	}
	plain, err := decrypt(k, data)
	if err != nil {
		return nil, err
	}
	if err := unpack(plain, "", true); err != nil {
		return nil, err
	}
	if err := unpack(plain, caDir, false); err != nil {
		return nil, err
	}
	return cmdInfo()
}

// archive: de huidige root (versleuteld archief, publieke sleutel, of een oude onversleutelde layout) opzij
// zetten in archive/<tijd>, zodat er een nieuwe root gemaakt kan worden. Er wordt niets gewist: met de oude
// vault-sleutel en passphrase blijft de oude root te openen. Een geopende root (tmpfs) wordt wel gewist;
// die staat versleuteld in het archief.
func cmdArchive() (any, error) {
	entries, err := os.ReadDir(vaultDir)
	if err != nil {
		return nil, err
	}
	var move []string
	for _, e := range entries {
		if e.Name() != archiveDir && !strings.HasPrefix(e.Name(), ".") {
			move = append(move, e.Name())
		}
	}
	if len(move) == 0 {
		return nil, errors.New("er is geen root om te archiveren")
	}
	name := time.Now().UTC().Format("20060102-150405")
	dst := filepath.Join(vaultDir, archiveDir, name)
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return nil, err
	}
	for _, n := range move {
		if err := os.Rename(vpath(n), filepath.Join(dst, n)); err != nil {
			return nil, fmt.Errorf("archiveren van %s mislukt: %v", n, err)
		}
	}
	if ce, err := os.ReadDir(caDir); err == nil {
		for _, e := range ce {
			_ = os.RemoveAll(filepath.Join(caDir, e.Name()))
		}
	}
	out, _ := cmdInfo()
	m := out.(map[string]any)
	m["archive"] = archiveDir + "/" + name
	return m, nil
}

func cmdMigrate() (any, error) {
	if exists(vpath("root.vault")) {
		return nil, errors.New("de root is al versleuteld")
	}
	if !legacyPresent() {
		return nil, errors.New("geen onversleutelde root gevonden")
	}
	if plainPresent() {
		return cmdInfo()
	}
	entries, _ := os.ReadDir(vaultDir)
	for _, e := range entries {
		switch e.Name() {
		case "root.vault", "vault.pub", "vault.pub.pending", archiveDir:
			continue
		}
		if err := copyTree(vpath(e.Name()), filepath.Join(caDir, e.Name())); err != nil {
			return nil, err
		}
	}
	return cmdInfo()
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.MkdirAll(t, info.Mode().Perm()|0o700)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(t, b, info.Mode().Perm())
	})
}

// ------------------------------------------------------------------ sleutelkluis (portal)
// Zonder mappen: alles via JSON op stdin/stdout. Het portal bewaart alleen de publieke sleutel.
type kvInput struct {
	Key   string   `json:"key"`   // privésleutel (tekst), alleen bij kv-open/kv-check
	Pub   string   `json:"pub"`   // publieke sleutel (base64)
	Items []string `json:"items"` // base64
}

func readKvInput() (kvInput, error) {
	var in kvInput
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	if err != nil {
		return in, err
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return in, errors.New("ongeldige invoer")
	}
	return in, nil
}

func kvPub(b64 string) (*pubKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("publieke kluissleutel is beschadigd")
	}
	return parsePub(raw)
}

// kvKey leest de privésleutel en controleert dat hij bij de actieve publieke sleutel hoort.
func kvKey(in kvInput) (*privKey, error) {
	k, err := parsePrivP(kvProf, []byte(in.Key))
	if err != nil {
		return nil, err
	}
	if in.Pub != "" {
		pub, err := kvPub(in.Pub)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(pub.raw, k.pubBytes()) != 1 {
			return nil, fmt.Errorf("deze kluissleutel (%s) hoort niet bij de actieve sleutelkluis (%s)",
				fingerprint(k.pubBytes()), fingerprint(pub.raw))
		}
	}
	return k, nil
}

func cmdKvKeygen() (any, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &privKey{dk: dk, x: x}
	return map[string]any{"key": encodePrivP(kvProf, k), "pub": base64.StdEncoding.EncodeToString(k.pubBytes()),
		"fingerprint": fingerprint(k.pubBytes())}, nil
}

func cmdKvCheck() (any, error) {
	in, err := readKvInput()
	if err != nil {
		return nil, err
	}
	k, err := kvKey(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fingerprint": fingerprint(k.pubBytes())}, nil
}

func cmdKvSeal() (any, error) {
	in, err := readKvInput()
	if err != nil {
		return nil, err
	}
	pub, err := kvPub(in.Pub)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(in.Items))
	for i, it := range in.Items {
		plain, err := base64.StdEncoding.DecodeString(it)
		if err != nil {
			return nil, errors.New("ongeldige invoer")
		}
		ct, err := encryptP(kvProf, pub, plain)
		if err != nil {
			return nil, err
		}
		out[i] = base64.StdEncoding.EncodeToString(ct)
	}
	return map[string]any{"items": out, "fingerprint": fingerprint(pub.raw)}, nil
}

func cmdKvOpen() (any, error) {
	in, err := readKvInput()
	if err != nil {
		return nil, err
	}
	k, err := kvKey(in)
	if err != nil {
		return nil, err
	}
	out := make([]any, len(in.Items))
	for i, it := range in.Items {
		ct, err := base64.StdEncoding.DecodeString(it)
		if err != nil {
			return nil, errors.New("ongeldige invoer")
		}
		if plain, err := decryptP(kvProf, k, ct); err == nil {
			out[i] = base64.StdEncoding.EncodeToString(plain)
		} // nil = niet te openen met deze sleutel
	}
	return map[string]any{"items": out}, nil
}

func main() {
	cmds := map[string]func() (any, error){
		"info": cmdInfo, "keygen": cmdKeygen, "check": cmdCheck, "commit": cmdCommit, "seal": cmdSeal,
		"verify-archive": cmdVerifyArchive, "open": cmdOpen, "migrate": cmdMigrate, "discard": cmdDiscard, "archive": cmdArchive,
		"kv-keygen": cmdKvKeygen, "kv-check": cmdKvCheck, "kv-seal": cmdKvSeal, "kv-open": cmdKvOpen,
	}
	if len(os.Args) != 2 || cmds[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "gebruik: rzpki-vault info|keygen|check|commit|seal|verify-archive|open|migrate|discard|archive|kv-keygen|kv-check|kv-seal|kv-open")
		os.Exit(1)
	}
	res, err := cmds[os.Args[1]]()
	if err != nil {
		fmt.Fprintln(os.Stderr, "FOUT:", err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
}
