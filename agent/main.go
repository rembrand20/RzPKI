// rzpki-agent: host-agent die het portal (in een container) toestaat een vaste
// set acties uit te voeren op de rootless Podman-omgeving van gebruiker rzpki.
//
// Luistert op een Unix-socket die alleen in de portal-container gemount is.
// Elke actie is expliciet; er is geen generieke "voer commando uit".
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	home       = os.Getenv("HOME")
	socketPath = env("RZPKI_AGENT_SOCKET", filepath.Join(home, ".local/share/rzpki/run/agent.sock"))
	quadletDir = filepath.Join(home, ".config/containers/systemd")
	stateDir   = filepath.Join(home, ".local/share/rzpki/state")
	stepImage  = env("RZPKI_STEPCA_IMAGE", "docker.io/smallstep/step-ca:0.28.4")
	rootImage  = env("RZPKI_ROOT_IMAGE", "localhost/rzpki-root:latest")
	caPort     = env("RZPKI_CA_PORT", "9000")
	network    = env("RZPKI_NETWORK", "rzpki.network")
	dbPassword = os.Getenv("STEPCA_DB_PASSWORD")
	mu         sync.Mutex // één actie tegelijk
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ------------------------------------------------------------------ helpers
type apiErr struct{ msg string }

func (e apiErr) Error() string { return e.msg }

func fail(format string, a ...any) error { return apiErr{fmt.Sprintf(format, a...)} }

func run(stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	log.Printf("exec %s %s -> err=%v", name, strings.Join(redact(args), " "), err)
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.LastIndex(msg, "FOUT:"); i >= 0 {
			msg = strings.TrimSpace(msg[i+5:])
		}
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return out.String(), fail("%s mislukt: %s", name, msg)
	}
	return out.String(), nil
}

func redact(a []string) []string {
	r := make([]string, len(a))
	for i, s := range a {
		if strings.Contains(strings.ToLower(s), "password") {
			s = "***"
		}
		r[i] = s
	}
	return r
}

func writeFile(path, content string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parseCert(p string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(p))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fail("geen geldig PEM-certificaat")
	}
	return x509.ParseCertificate(b.Bytes)
}

// ------------------------------------------------------------------ quadlets
const caQuadlet = `# Beheerd door rzpki-agent - intermediate CA (step-ca)
[Unit]
Description=Rz//PKI intermediate CA %[1]s (step-ca)
After=rzpki-db.service
Requires=rzpki-db.service

[Container]
Image=%[2]s
ContainerName=%[1]s
Network=%[3]s
PublishPort=%[4]s:9000
Volume=%[1]s:/home/step:Z
# Het image start standaard met --password-file; onze intermediate-sleutel heeft geen wachtwoord.
Exec=/usr/local/bin/step-ca /home/step/config/ca.json
NoNewPrivileges=true
HealthCmd=step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt
HealthInterval=60s

[Service]
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`

// ------------------------------------------------------------------ intermediate (step-ca)
type caParams struct {
	CN              string            `json:"cn"`
	KeyType         string            `json:"key_type"`
	CAJson          json.RawMessage   `json:"ca_json"`
	Templates       map[string]string `json:"templates"`
	RootPEM         string            `json:"root_pem"`
	IntermediatePEM string            `json:"intermediate_pem"`
	CA              string            `json:"ca"` // leeg = standaard-CA, anders een extra intermediate
}

func caPrepare(p caParams) (any, error) {
	if !nameRe.MatchString(p.CN) {
		return nil, fail("ongeldige CA-naam")
	}
	kty := map[string]string{"rsa3072": "--kty RSA --size 3072", "rsa4096": "--kty RSA --size 4096",
		"ec256": "--kty EC --crv P-256", "ec384": "--kty EC --crv P-384"}[p.KeyType]
	if kty == "" {
		return nil, fail("onbekend sleuteltype")
	}
	port := caPort
	if p.CA != "" {
		var err error
		if port, err = registerCA(p.CA); err != nil {
			return nil, err
		}
		if err := ensureCADB(p.CA); err != nil {
			return nil, err
		}
	}
	if st := containerState(caName(p.CA)); st == "running" {
		return nil, fail("deze intermediate CA draait al; stop hem eerst als je opnieuw wilt installeren")
	}
	createCAVolume(p.CA)
	// CN gaat via stdin om quoting-problemen te voorkomen
	script := `set -e; read -r CN; mkdir -p /home/step/certs /home/step/secrets /home/step/config /home/step/templates
step certificate create "$CN" /home/step/certs/intermediate.csr /home/step/secrets/intermediate_ca_key --csr ` + kty + ` --no-password --insecure -f >/dev/null 2>&1
chmod 600 /home/step/secrets/intermediate_ca_key; cat /home/step/certs/intermediate.csr`
	out, err := stepRun(p.CA, p.CN+"\n", script)
	if err != nil {
		return nil, err
	}
	return map[string]any{"csr": out, "port": port}, nil
}

var tplNames = map[string]bool{"web.tpl": true, "acme.tpl": true, "client.tpl": true, "code.tpl": true, "tpl.tpl": true}

func caInstall(p caParams) (any, error) {
	if err := checkCA(p.CA); err != nil {
		return nil, err
	}
	root, err := parseCert(p.RootPEM)
	if err != nil {
		return nil, fail("root: %v", err)
	}
	ica, err := parseCert(p.IntermediatePEM)
	if err != nil {
		return nil, fail("intermediate: %v", err)
	}
	if err := ica.CheckSignatureFrom(root); err != nil {
		return nil, fail("intermediate is niet door deze root ondertekend")
	}
	var cfg map[string]any
	if err := json.Unmarshal(p.CAJson, &cfg); err != nil {
		return nil, fail("ca.json ongeldig: %v", err)
	}
	if dbPassword == "" {
		return nil, fail("STEPCA_DB_PASSWORD ontbreekt in agent.env")
	}
	caJSON := strings.ReplaceAll(string(p.CAJson), "${STEPCA_DB_PASSWORD}", dbPassword)
	for n := range p.Templates {
		if !tplNames[n] {
			return nil, fail("onbekend template %s", n)
		}
	}
	// Controleer dat het cert bij de sleutel in het volume hoort
	csrOut, err := stepRun(p.CA, "", "cat /home/step/certs/intermediate.csr")
	if err != nil {
		return nil, fail("geen voorbereide intermediate gevonden (eerst prepare)")
	}
	cb, _ := pem.Decode([]byte(csrOut))
	if cb == nil {
		return nil, fail("CSR in volume onleesbaar")
	}
	csr, err := x509.ParseCertificateRequest(cb.Bytes)
	if err != nil {
		return nil, err
	}
	if !publicKeyEqual(csr.PublicKey, ica.PublicKey) {
		return nil, fail("intermediate-certificaat hoort niet bij de sleutel in de CA")
	}
	// Bestanden schrijven: één tar-achtige stream via shell met here-docs is foutgevoelig,
	// daarom per bestand een aparte (korte) run.
	files := map[string]string{
		"/home/step/certs/root_ca.crt":         p.RootPEM,
		"/home/step/certs/intermediate_ca.crt": p.IntermediatePEM,
		"/home/step/config/ca.json":            caJSON,
	}
	for n, c := range p.Templates {
		files["/home/step/templates/"+n] = c
	}
	for path, content := range files {
		if _, err := stepRun(p.CA, content, "cat > '"+path+"'"); err != nil {
			return nil, err
		}
	}
	if _, err := stepRun(p.CA, "", "chmod 600 /home/step/config/ca.json"); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(quadletDir, caName(p.CA)+".container"),
		fmt.Sprintf(caQuadlet, caName(p.CA), stepImage, network, caPortOf(p.CA)), 0o644); err != nil {
		return nil, err
	}
	if err := unitCtl("daemon-reload", ""); err != nil {
		return nil, err
	}
	_ = unitCtl("stop", caUnit(p.CA))
	if err := unitCtl("start", caUnit(p.CA)); err != nil {
		return nil, err
	}
	if err := waitHealth(p.CA, root, 90*time.Second); err != nil {
		logs, _ := containerLogs(caName(p.CA), 30)
		// Niet blijven herstarten; zo kan de installatie meteen opnieuw.
		_ = unitCtl("stop", caUnit(p.CA))
		return nil, fail("step-ca start niet: %v\n%s", err, logs)
	}
	return map[string]any{"ok": true}, nil
}

// caConfigure werkt ca.json en de templates van een geïnstalleerde CA bij (bijv. nieuwe provisioners) en herstart
// step-ca. Start hij niet, dan worden de oude bestanden teruggezet. Sleutels en certificaten blijven onaangeroerd.
func caConfigure(p caParams) (any, error) {
	if err := checkCA(p.CA); err != nil {
		return nil, err
	}
	if containerState(caName(p.CA)) == "absent" {
		return nil, fail("de intermediate CA is nog niet geïnstalleerd")
	}
	var cfg map[string]any
	if err := json.Unmarshal(p.CAJson, &cfg); err != nil {
		return nil, fail("ca.json ongeldig: %v", err)
	}
	if dbPassword == "" {
		return nil, fail("STEPCA_DB_PASSWORD ontbreekt in agent.env")
	}
	for n := range p.Templates {
		if !tplNames[n] {
			return nil, fail("onbekend template %s", n)
		}
	}
	rootPEM, err := stepRun(p.CA, "", "cat /home/step/certs/root_ca.crt")
	if err != nil {
		return nil, fail("root-certificaat van de CA niet gevonden")
	}
	root, err := parseCert(rootPEM)
	if err != nil {
		return nil, fail("root: %v", err)
	}
	files := map[string]string{"/home/step/config/ca.json": strings.ReplaceAll(string(p.CAJson), "${STEPCA_DB_PASSWORD}", dbPassword)}
	for n, c := range p.Templates {
		files["/home/step/templates/"+n] = c
	}
	old := map[string]string{}
	for path := range files {
		if c, err := stepRun(p.CA, "", "cat '"+path+"' 2>/dev/null || true"); err == nil {
			old[path] = c
		}
	}
	write := func(m map[string]string) error {
		for path, content := range m {
			if _, err := stepRun(p.CA, content, "cat > '"+path+"'"); err != nil {
				return err
			}
		}
		_, err := stepRun(p.CA, "", "chmod 600 /home/step/config/ca.json")
		return err
	}
	if err := write(files); err != nil {
		return nil, err
	}
	if err := unitCtl("restart", caUnit(p.CA)); err == nil {
		if err = waitHealth(p.CA, root, 90*time.Second); err == nil {
			return map[string]any{"ok": true}, nil
		}
	}
	logs, _ := containerLogs(caName(p.CA), 30)
	if old["/home/step/config/ca.json"] != "" {
		_ = write(old)
		_ = unitCtl("restart", caUnit(p.CA))
		_ = waitHealth(p.CA, root, 60*time.Second)
	}
	return nil, fail("step-ca start niet met de nieuwe configuratie; de oude is teruggezet.\n%s", logs)
}

// caSSHInit maakt (eenmalig) de SSH-CA-sleutels voor host- en gebruikerscertificaten in het CA-volume.
// Bestaan ze al, dan blijven ze: anders worden alle uitgegeven SSH-certificaten en vertrouwensregels ongeldig.
func caSSHInit(p caParams) (any, error) {
	if err := checkCA(p.CA); err != nil {
		return nil, err
	}
	if containerState(caName(p.CA)) == "absent" {
		return nil, fail("de intermediate CA is nog niet geïnstalleerd")
	}
	script := `set -e; cd /home/step/secrets
for t in host user; do
  if [ ! -s ssh_${t}_ca_key ]; then
    step crypto keypair ssh_${t}_ca_key.pub ssh_${t}_ca_key --kty EC --crv P-256 --no-password --insecure -f >/dev/null 2>&1
    chmod 600 ssh_${t}_ca_key; echo "nieuw: $t"
  fi
done`
	out, err := stepRun(p.CA, "", script)
	if err != nil {
		return nil, fail("SSH-sleutels maken mislukt: %v", err)
	}
	return map[string]any{"ok": true, "created": strings.Count(out, "nieuw:")}, nil
}

// ------------------------------------------------------------------ intermediate opnieuw laten tekenen (root vervangen)
// Bij het vervangen van de root blijft de intermediate-sleutel dezelfde: de nieuwe root tekent een nieuw certificaat
// met precies hetzelfde onderwerp en dezelfde publieke sleutel. Daardoor blijven alle uitgegeven certificaten geldig
// (ze passen onder het oude én het nieuwe intermediate-certificaat) en blijven de CRL en ACME gewoon werken.

func currentIntermediate(slug string) (*x509.Certificate, error) {
	out, err := stepRun(slug, "", "cat /home/step/certs/intermediate_ca.crt")
	if err != nil {
		return nil, fail("intermediate-certificaat van de CA niet gevonden")
	}
	return parseCert(out)
}

// caRecertCSR maakt een CSR met de bestaande intermediate-sleutel en hetzelfde onderwerp.
func caRecertCSR(p caParams) (any, error) {
	if err := checkCA(p.CA); err != nil {
		return nil, err
	}
	cur, err := currentIntermediate(p.CA)
	if err != nil {
		return nil, err
	}
	cn := cur.Subject.CommonName
	if cn == "" || strings.ContainsAny(cn, "\n\r") {
		return nil, fail("het huidige intermediate-certificaat heeft geen bruikbare naam")
	}
	script := `set -e; read -r CN
step certificate create "$CN" /home/step/certs/intermediate-recert.csr --csr --key /home/step/secrets/intermediate_ca_key -f >/dev/null 2>&1
cat /home/step/certs/intermediate-recert.csr`
	out, err := stepRun(p.CA, cn+"\n", script)
	if err != nil {
		return nil, err
	}
	csr, err := parseCSR(out)
	if err != nil {
		return nil, err
	}
	if !publicKeyEqual(csr.PublicKey, cur.PublicKey) {
		return nil, fail("CSR hoort niet bij de intermediate-sleutel")
	}
	return map[string]any{"csr": out, "cn": cn}, nil
}

// caRecertify installeert de nieuwe root en het opnieuw getekende intermediate-certificaat en herstart step-ca.
// Start hij niet, dan worden de oude certificaten teruggezet.
func caRecertify(p caParams) (any, error) {
	if err := checkCA(p.CA); err != nil {
		return nil, err
	}
	root, err := parseCert(p.RootPEM)
	if err != nil {
		return nil, fail("root: %v", err)
	}
	ica, err := parseCert(p.IntermediatePEM)
	if err != nil {
		return nil, fail("intermediate: %v", err)
	}
	if err := ica.CheckSignatureFrom(root); err != nil {
		return nil, fail("intermediate is niet door deze root ondertekend")
	}
	cur, err := currentIntermediate(p.CA)
	if err != nil {
		return nil, err
	}
	if !publicKeyEqual(ica.PublicKey, cur.PublicKey) {
		return nil, fail("het nieuwe intermediate-certificaat hoort niet bij de sleutel van de CA")
	}
	if !bytes.Equal(ica.RawSubject, cur.RawSubject) {
		return nil, fail("het onderwerp van het nieuwe intermediate-certificaat wijkt af (%s ≠ %s); uitgegeven certificaten zouden dan niet meer passen", ica.Subject, cur.Subject)
	}
	ts := time.Now().Format("20060102-150405")
	certs := map[string]string{"/home/step/certs/root_ca.crt": p.RootPEM, "/home/step/certs/intermediate_ca.crt": p.IntermediatePEM}
	old := map[string]string{}
	for path := range certs {
		c, err := stepRun(p.CA, "", "cat '"+path+"'")
		if err != nil {
			return nil, fail("%s niet gevonden", path)
		}
		old[path] = c
		if _, err := stepRun(p.CA, c, "cat > '"+path+".vorige-"+ts+"'"); err != nil {
			return nil, err
		}
	}
	write := func(m map[string]string) error {
		for path, content := range m {
			if _, err := stepRun(p.CA, content, "cat > '"+path+"'"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write(certs); err != nil {
		_ = write(old)
		return nil, err
	}
	if err := unitCtl("restart", caUnit(p.CA)); err == nil {
		if err = waitHealth(p.CA, root, 90*time.Second); err == nil {
			return map[string]any{"ok": true}, nil
		}
	}
	logs, _ := containerLogs(caName(p.CA), 30)
	_ = write(old)
	_ = unitCtl("restart", caUnit(p.CA))
	if prev, err := parseCert(old["/home/step/certs/root_ca.crt"]); err == nil {
		_ = waitHealth(p.CA, prev, 60*time.Second)
	}
	return nil, fail("step-ca start niet met de nieuwe root; de oude certificaten zijn teruggezet.\n%s", logs)
}

func publicKeyEqual(a, b any) bool {
	// Let op: crypto.PublicKey is een eigen type (geen alias van any), dus Equal(any) matcht niet.
	if x, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return x.Equal(b)
	}
	return false
}

func waitHealth(slug string, root *x509.Certificate, d time.Duration) error {
	port := caPortOf(slug)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
	end := time.Now().Add(d)
	var last error
	for time.Now().Before(end) {
		r, err := cl.Get("https://127.0.0.1:" + port + "/health")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return nil
			}
			last = fmt.Errorf("status %d", r.StatusCode)
		} else {
			last = err
		}
		time.Sleep(2 * time.Second)
	}
	return last
}

// ------------------------------------------------------------------ service control (alleen de intermediate;
// de root gaat via root/start en root/stop vanwege de versleuteling)
func control(name, action string) (any, error) {
	slug := ""
	if name != "ca" {
		var ok bool
		if slug, ok = strings.CutPrefix(name, "ca-"); !ok || checkCA(slug) != nil {
			return nil, fail("de root zet je aan/uit via root/start en root/stop")
		}
	}
	if action != "start" && action != "stop" && action != "restart" {
		return nil, fail("onbekende actie")
	}
	if err := unitCtl(action, caUnit(slug)); err != nil {
		return nil, err
	}
	return map[string]any{"state": containerState(caName(slug))}, nil
}

func status() (any, error) {
	st := map[string]string{}
	for _, c := range []string{"rzpki-db", "rzpki-portal", "rzpki-root"} {
		st[c] = containerState(c)
	}
	for _, s := range allCAs() {
		st[caName(s)] = containerState(caName(s))
	}
	return map[string]any{"containers": st, "root": rootStatus(), "time": time.Now().UTC()}, nil
}

var logNames = map[string]bool{"rzpki-ca": true, "rzpki-root": true, "rzpki-db": true, "rzpki-portal": true}

func logs(name string, lines int) (any, error) {
	if slug, ok := strings.CutPrefix(name, "rzpki-ca-"); !logNames[name] && !(ok && checkCA(slug) == nil) {
		return nil, fail("onbekende container")
	}
	if lines <= 0 || lines > 1000 {
		lines = 200
	}
	out, err := containerLogs(name, lines)
	if err != nil {
		return map[string]any{"logs": ""}, nil
	}
	return map[string]any{"logs": out}, nil
}

func portalReload() (any, error) {
	err := portalReloadCmd()
	return map[string]any{"ok": err == nil}, err
}

func parseCSR(p string) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode([]byte(p))
	if b == nil || !strings.Contains(b.Type, "CERTIFICATE REQUEST") {
		return nil, fail("geen geldige CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, fail("CSR niet leesbaar: %v", err)
	}
	return csr, nil
}

// ------------------------------------------------------------------ HTTP
// Leesacties (status, taken, logs, sleutel ophalen) lopen altijd; wijzigende acties één tegelijk.
// Een taak (root aan/uit) houdt de lock vast tot hij klaar is.
func handle(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	var res any
	var err error
	decode := func(v any) error {
		if r.Method != http.MethodPost {
			return fail("POST vereist")
		}
		return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
	}
	// streams (geen JSON, geen actie-lock)
	switch path {
	case "backup/download":
		backupDownload(w, r.URL.Query().Get("name"))
		return
	case "backup/upload":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeJSON(w, 405, map[string]string{"error": "POST vereist"})
			return
		}
		res, err := backupUpload(r)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
		return
	}
	readOnly := path == "status" || path == "ca/list" || path == "root/pending-key" || strings.HasPrefix(path, "jobs/") || strings.HasPrefix(path, "logs/") ||
		path == "backup/key" || path == "backup/list" || path == "backup/check" || path == "ops/status" || path == "ops/request" ||
		strings.HasPrefix(path, "scan/")
	isJob := path == "root/start" || path == "root/stop" || path == "backup/restore"
	if !readOnly {
		if !mu.TryLock() {
			writeJSON(w, 409, map[string]string{"error": "er loopt al een actie op de PKI; wacht tot die klaar is"})
			return
		}
		if !isJob {
			defer mu.Unlock()
		}
	}
	jobStarted := false
	var p rootParams
	switch {
	case path == "status":
		res, err = status()
	case strings.HasPrefix(path, "jobs/"):
		res, err = jobStatus(strings.TrimPrefix(path, "jobs/"))
	case path == "root/install":
		if err = decode(&p); err == nil {
			res, err = rootInstall(p)
		}
	case path == "root/pending-key":
		res, err = rootPendingKey()
	case path == "root/newkey":
		res, err = rootNewKey()
	case path == "root/verify":
		if err = decode(&p); err == nil {
			res, err = rootVerify(p)
		}
	case path == "root/start":
		if err = decode(&p); err == nil {
			res, err = rootStartJob(p)
			jobStarted = err == nil
		}
	case path == "root/stop":
		res, err = rootStopJob()
		jobStarted = err == nil
	case path == "root/sign":
		if err = decode(&p); err == nil {
			res, err = rootSign(p)
		}
	case path == "root/crl":
		if err = decode(&p); err == nil {
			res, err = rootCRL(p)
		}
	case path == "ca/prepare":
		var c caParams
		if err = decode(&c); err == nil {
			res, err = caPrepare(c)
		}
	case path == "ca/install":
		var c caParams
		if err = decode(&c); err == nil {
			res, err = caInstall(c)
		}
	case path == "ca/recert-csr":
		var c caParams
		_ = decode(&c) // zonder body of met [] = standaard-CA
		res, err = caRecertCSR(c)
	case path == "ca/list":
		res, err = caList()
	case path == "ca/recertify":
		var c caParams
		if err = decode(&c); err == nil {
			res, err = caRecertify(c)
		}
	case path == "root/archive":
		if err = decode(&p); err == nil {
			res, err = rootArchive(p)
		}
	case path == "ca/configure":
		var c caParams
		if err = decode(&c); err == nil {
			res, err = caConfigure(c)
		}
	case path == "ca/ssh-init":
		var c caParams
		_ = decode(&c)
		res, err = caSSHInit(c)
	case strings.HasPrefix(path, "control/"):
		parts := strings.Split(path, "/")
		if len(parts) == 3 && r.Method == http.MethodPost {
			res, err = control(parts[1], parts[2])
		} else {
			err = fail("gebruik POST /v1/control/ca/<start|stop|restart>")
		}
	case strings.HasPrefix(path, "logs/"):
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		res, err = logs(strings.TrimPrefix(path, "logs/"), n)
	case path == "portal/reload":
		res, err = portalReload()
	case path == "backup/key":
		res, err = backupKeyInfo()
	case path == "backup/newkey":
		res, err = backupNewKey()
	case path == "backup/confirm":
		var q struct {
			Code string `json:"code"`
		}
		if err = decode(&q); err == nil {
			res, err = backupConfirmKey(q.Code)
		}
	case path == "backup/discard":
		_ = os.Remove(filepath.Join(stateDir, "backup.pub.pending"))
		res = map[string]any{"ok": true}
	case path == "backup/list":
		res, err = backupList()
	case path == "backup/delete":
		var q restoreReq
		if err = decode(&q); err == nil {
			res, err = backupDelete(q.Name)
		}
	case path == "backup/check":
		var q restoreReq
		if err = decode(&q); err == nil {
			res, err = backupCheck(q)
		}
	case path == "backup/restore":
		var q restoreReq
		if err = decode(&q); err == nil {
			res, err = backupRestoreJob(q)
			jobStarted = err == nil
		}
	case path == "scan/start":
		var q scanReq
		if err = decode(&q); err == nil {
			res, err = scanStart(q)
		}
	case path == "scan/status":
		res, err = scanStatus(r.URL.Query().Get("results") == "1")
	case path == "ops/status":
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		res, err = opsStatus(r.URL.Query().Get("log"), n)
	case path == "ops/request":
		var q opsReq
		if err = decode(&q); err == nil {
			res, err = opsRequest(q)
		}
	case path == "ops/config":
		var c opsConfig
		if err = decode(&c); err == nil {
			res, err = opsConfigure(c)
		}
	case path == "ops/sshkey":
		var q struct {
			Renew bool `json:"renew"`
		}
		if err = decode(&q); err == nil {
			res, err = sftpKey(q.Renew)
		}
	default:
		if isJob {
			mu.Unlock()
		}
		http.NotFound(w, r)
		return
	}
	if isJob && !jobStarted {
		mu.Unlock() // taak niet gestart: lock zelf vrijgeven
	}
	if err != nil {
		var ae apiErr
		code := 500
		if errors.As(err, &ae) {
			code = 400
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "backup":
			log.SetOutput(io.Discard)
			os.Exit(backupCLI(os.Args[2:]))
		case "version":
			fmt.Println(version)
			return
		}
	}
	_ = os.MkdirAll(filepath.Dir(socketPath), 0o750)
	_ = os.MkdirAll(stateDir, 0o700)
	_ = os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatal(err)
	}
	// De portal-container (www-data, andere subuid) moet kunnen verbinden. De socket staat
	// onder de home-map van rzpki (0700), dus andere host-gebruikers kunnen er niet bij.
	_ = os.Chmod(filepath.Dir(socketPath), 0o755)
	_ = os.Chmod(socketPath, 0o666)
	log.Printf("rzpki-agent luistert op %s", socketPath)
	srv := &http.Server{Handler: http.HandlerFunc(handle), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(l))
}
