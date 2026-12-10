// rzpki-agent: host-agent die het portal (in een container) toestaat een vaste
// set acties uit te voeren op de rootless Podman-omgeving van gebruiker rzpki.
//
// Luistert op een Unix-socket die alleen in de portal-container gemount is.
// Elke actie is expliciet; er is geen generieke "voer commando uit".
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

func systemctl(args ...string) error {
	_, err := run("", "systemctl", append([]string{"--user"}, args...)...)
	return err
}

func containerState(name string) string {
	out, err := run("", "podman", "inspect", "--format", "{{.State.Status}}", name)
	if err != nil {
		// Quadlet draait containers met --rm: een gestopte container bestaat niet meer.
		// Is de quadlet er wel, dan is hij geïnstalleerd maar uit.
		if _, e := os.Stat(filepath.Join(quadletDir, name+".container")); e == nil {
			return "stopped"
		}
		return "absent"
	}
	return strings.TrimSpace(out)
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
const rootQuadlet = `# Beheerd door rzpki-agent - root CA (offline: geen netwerk, standaard uit)
[Unit]
Description=RzPKI offline root CA

[Container]
Image=%s
ContainerName=rzpki-root
Network=none
Volume=rzpki-root:/ca:Z
NoNewPrivileges=true
DropCapability=ALL
ReadOnly=true
Tmpfs=/tmp
`

const caQuadlet = `# Beheerd door rzpki-agent - intermediate CA (step-ca)
[Unit]
Description=RzPKI intermediate CA (step-ca)
After=rzpki-db.service
Requires=rzpki-db.service

[Container]
Image=%s
ContainerName=rzpki-ca
Network=%s
PublishPort=%s:9000
Volume=rzpki-ca:/home/step:Z
NoNewPrivileges=true
HealthCmd=step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt
HealthInterval=60s

[Service]
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`

func ensureRootQuadlet() error {
	if err := writeFile(filepath.Join(quadletDir, "rzpki-root.container"), fmt.Sprintf(rootQuadlet, rootImage), 0o644); err != nil {
		return err
	}
	return systemctl("daemon-reload")
}

// ------------------------------------------------------------------ root
var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9 .()_-]{1,64}$`)
	urlRe  = regexp.MustCompile(`^https?://[A-Za-z0-9.:-]+$`)
	ncRe   = regexp.MustCompile(`^[A-Za-z0-9.,:;/_-]*$`)
	hexRe  = regexp.MustCompile(`^[0-9A-Fa-f]{1,64}$`)
	fqdnRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

type rootParams struct {
	Passphrase       string `json:"passphrase"`
	CN               string `json:"cn"`
	O                string `json:"o"`
	C                string `json:"c"`
	Days             int    `json:"days"`
	KeyType          string `json:"key_type"`
	IntermediateDays int    `json:"intermediate_days"`
	CRLDays          int    `json:"crl_days"`
	PublishBaseURL   string `json:"publish_base_url"`
	NameConstraints  string `json:"name_constraints"`
	CSR              string `json:"csr"`
	Serial           string `json:"serial"`
}

func (p rootParams) envArgs() ([]string, error) {
	var a []string
	add := func(k, v string) { a = append(a, "-e", k+"_IN="+v) }
	if p.CN != "" {
		if !nameRe.MatchString(p.CN) {
			return nil, fail("ongeldige root-naam")
		}
		add("ROOT_CN", p.CN)
	}
	if p.O != "" {
		if !nameRe.MatchString(p.O) {
			return nil, fail("ongeldige organisatie")
		}
		add("ROOT_O", p.O)
	}
	if p.C != "" {
		add("ROOT_C", p.C)
	}
	if p.Days > 0 {
		add("ROOT_DAYS", strconv.Itoa(p.Days))
	}
	if p.KeyType != "" {
		add("ROOT_KEY", p.KeyType)
	}
	if p.IntermediateDays > 0 {
		add("INTERMEDIATE_DAYS", strconv.Itoa(p.IntermediateDays))
	}
	if p.CRLDays > 0 {
		add("CRL_DAYS", strconv.Itoa(p.CRLDays))
	}
	if p.PublishBaseURL != "" {
		if !urlRe.MatchString(p.PublishBaseURL) {
			return nil, fail("ongeldige publicatie-URL")
		}
		add("PUBLISH_BASE_URL", p.PublishBaseURL)
	}
	if !ncRe.MatchString(p.NameConstraints) {
		return nil, fail("ongeldige name constraints")
	}
	a = append(a, "-e", "NAME_CONSTRAINTS_IN="+p.NameConstraints)
	return a, nil
}

// withRoot start de root-container indien nodig en zet hem daarna terug in de oude staat.
func withRoot(fn func() (string, error)) (string, error) {
	if err := ensureRootQuadlet(); err != nil {
		return "", err
	}
	was := containerState("rzpki-root") == "running"
	if !was {
		if err := systemctl("start", "rzpki-root.service"); err != nil {
			return "", err
		}
		for i := 0; i < 30 && containerState("rzpki-root") != "running"; i++ {
			time.Sleep(time.Second)
		}
	}
	out, err := fn()
	if !was {
		_ = systemctl("stop", "rzpki-root.service")
	}
	cacheRootStatus()
	return out, err
}

func rootExec(stdin string, envArgs []string, args ...string) (string, error) {
	a := append([]string{"exec", "-i"}, envArgs...)
	a = append(a, "rzpki-root", "rzpki-root")
	a = append(a, args...)
	return run(stdin, "podman", a...)
}

func cacheRootStatus() {
	if containerState("rzpki-root") != "running" {
		return
	}
	if out, err := rootExec("", nil, "status"); err == nil {
		_ = writeFile(filepath.Join(stateDir, "root-status.json"), out, 0o600)
	}
}

func rootStatus() json.RawMessage {
	if containerState("rzpki-root") == "running" {
		cacheRootStatus()
	}
	b, err := os.ReadFile(filepath.Join(stateDir, "root-status.json"))
	if err != nil || !json.Valid(b) {
		return json.RawMessage(`{"installed":false}`)
	}
	return b
}

func checkPass(p string) error {
	if len(p) < 12 || strings.ContainsAny(p, "\n\r") {
		return fail("passphrase moet minimaal 12 tekens zijn (zonder regeleinden)")
	}
	return nil
}

func rootInstall(p rootParams) (any, error) {
	if err := checkPass(p.Passphrase); err != nil {
		return nil, err
	}
	if p.KeyType != "rsa4096" && p.KeyType != "ec384" {
		return nil, fail("sleuteltype moet rsa4096 of ec384 zijn")
	}
	envA, err := p.envArgs()
	if err != nil {
		return nil, err
	}
	if s := rootStatus(); strings.Contains(string(s), `"installed":true`) {
		return nil, fail("root CA is al geïnstalleerd")
	}
	out, err := withRoot(func() (string, error) { return rootExec(p.Passphrase+"\n", envA, "init") })
	if err != nil {
		return nil, err
	}
	if _, err := parseCert(out); err != nil {
		return nil, err
	}
	return map[string]any{"cert": out, "status": rootStatus()}, nil
}

func rootSign(p rootParams) (any, error) {
	if err := checkPass(p.Passphrase); err != nil {
		return nil, err
	}
	b, _ := pem.Decode([]byte(p.CSR))
	if b == nil || !strings.Contains(b.Type, "CERTIFICATE REQUEST") {
		return nil, fail("geen geldige CSR")
	}
	if _, err := x509.ParseCertificateRequest(b.Bytes); err != nil {
		return nil, fail("CSR niet leesbaar: %v", err)
	}
	envA, err := p.envArgs()
	if err != nil {
		return nil, err
	}
	out, err := withRoot(func() (string, error) { return rootExec(p.Passphrase+"\n"+p.CSR, envA, "sign") })
	if err != nil {
		return nil, err
	}
	return map[string]any{"cert": out}, nil
}

func rootCRL(p rootParams) (any, error) {
	if err := checkPass(p.Passphrase); err != nil {
		return nil, err
	}
	args := []string{"crl"}
	if p.Serial != "" {
		if !hexRe.MatchString(p.Serial) {
			return nil, fail("ongeldige serial")
		}
		args = []string{"revoke", p.Serial}
	}
	out, err := withRoot(func() (string, error) { return rootExec(p.Passphrase+"\n", nil, args...) })
	if err != nil {
		return nil, err
	}
	return map[string]any{"crl": out, "status": rootStatus()}, nil
}

func rootCert() (any, error) {
	out, err := withRoot(func() (string, error) { return rootExec("", nil, "cert") })
	if err != nil {
		return nil, err
	}
	return map[string]any{"cert": out}, nil
}

// ------------------------------------------------------------------ intermediate (step-ca)
type caParams struct {
	CN              string            `json:"cn"`
	KeyType         string            `json:"key_type"`
	CAJson          json.RawMessage   `json:"ca_json"`
	Templates       map[string]string `json:"templates"`
	RootPEM         string            `json:"root_pem"`
	IntermediatePEM string            `json:"intermediate_pem"`
}

func stepRun(stdin string, shell string) (string, error) {
	return run(stdin, "podman", "run", "--rm", "-i", "--network=none", "-v", "rzpki-ca:/home/step:Z",
		"--entrypoint", "/bin/sh", stepImage, "-c", shell)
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
	if st := containerState("rzpki-ca"); st == "running" {
		return nil, fail("de intermediate CA draait al; stop hem eerst als je opnieuw wilt installeren")
	}
	_, _ = run("", "podman", "volume", "create", "--ignore", "rzpki-ca")
	// CN gaat via stdin om quoting-problemen te voorkomen
	script := `set -e; read -r CN; mkdir -p /home/step/certs /home/step/secrets /home/step/config /home/step/templates
step certificate create "$CN" /home/step/certs/intermediate.csr /home/step/secrets/intermediate_ca_key --csr ` + kty + ` --no-password --insecure -f >/dev/null 2>&1
chmod 600 /home/step/secrets/intermediate_ca_key; cat /home/step/certs/intermediate.csr`
	out, err := stepRun(p.CN+"\n", script)
	if err != nil {
		return nil, err
	}
	return map[string]any{"csr": out}, nil
}

var tplNames = map[string]bool{"web.tpl": true, "acme.tpl": true, "client.tpl": true, "code.tpl": true}

func caInstall(p caParams) (any, error) {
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
	csrOut, err := stepRun("", "cat /home/step/certs/intermediate.csr")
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
		if _, err := stepRun(content, "cat > '"+path+"'"); err != nil {
			return nil, err
		}
	}
	if _, err := stepRun("", "chmod 600 /home/step/config/ca.json"); err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(quadletDir, "rzpki-ca.container"),
		fmt.Sprintf(caQuadlet, stepImage, network, caPort), 0o644); err != nil {
		return nil, err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return nil, err
	}
	_ = systemctl("stop", "rzpki-ca.service")
	if err := systemctl("start", "rzpki-ca.service"); err != nil {
		return nil, err
	}
	if err := waitHealth(root, 90*time.Second); err != nil {
		logs, _ := run("", "podman", "logs", "--tail", "30", "rzpki-ca")
		return nil, fail("step-ca start niet: %v\n%s", err, logs)
	}
	return map[string]any{"ok": true}, nil
}

func publicKeyEqual(a, b any) bool {
	if x, ok := a.(interface{ Equal(any) bool }); ok {
		return x.Equal(b)
	}
	return false
}

func waitHealth(root *x509.Certificate, d time.Duration) error {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
	end := time.Now().Add(d)
	var last error
	for time.Now().Before(end) {
		r, err := cl.Get("https://127.0.0.1:" + caPort + "/health")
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

// ------------------------------------------------------------------ service control
var services = map[string]string{"root": "rzpki-root.service", "ca": "rzpki-ca.service"}

func control(name, action string) (any, error) {
	svc, ok := services[name]
	if !ok {
		return nil, fail("onbekende service")
	}
	if action != "start" && action != "stop" && action != "restart" {
		return nil, fail("onbekende actie")
	}
	if name == "root" {
		if err := ensureRootQuadlet(); err != nil {
			return nil, err
		}
	}
	if err := systemctl(action, svc); err != nil {
		return nil, err
	}
	if name == "root" && action != "stop" {
		time.Sleep(time.Second)
		cacheRootStatus()
	}
	return map[string]any{"state": containerState("rzpki-" + name)}, nil
}

func status() (any, error) {
	st := map[string]string{}
	for _, c := range []string{"rzpki-db", "rzpki-portal", "rzpki-root", "rzpki-ca"} {
		st[c] = containerState(c)
	}
	return map[string]any{"containers": st, "root": rootStatus(), "time": time.Now().UTC()}, nil
}

var logNames = map[string]bool{"rzpki-ca": true, "rzpki-root": true, "rzpki-db": true, "rzpki-portal": true}

func logs(name string, lines int) (any, error) {
	if !logNames[name] {
		return nil, fail("onbekende container")
	}
	if lines <= 0 || lines > 1000 {
		lines = 200
	}
	out, err := run("", "podman", "logs", "--tail", strconv.Itoa(lines), name)
	if err != nil {
		return map[string]any{"logs": ""}, nil
	}
	return map[string]any{"logs": out}, nil
}

func portalReload() (any, error) {
	_, err := run("", "podman", "exec", "rzpki-portal", "apachectl", "-k", "graceful")
	return map[string]any{"ok": err == nil}, err
}

// ------------------------------------------------------------------ HTTP
func handle(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	var res any
	var err error
	decode := func(v any) error {
		if r.Method != http.MethodPost {
			return fail("POST vereist")
		}
		return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case path == "status":
		res, err = status()
	case path == "root/install":
		var p rootParams
		if err = decode(&p); err == nil {
			res, err = rootInstall(p)
		}
	case path == "root/sign":
		var p rootParams
		if err = decode(&p); err == nil {
			res, err = rootSign(p)
		}
	case path == "root/crl":
		var p rootParams
		if err = decode(&p); err == nil {
			res, err = rootCRL(p)
		}
	case path == "root/cert":
		res, err = rootCert()
	case path == "ca/prepare":
		var p caParams
		if err = decode(&p); err == nil {
			res, err = caPrepare(p)
		}
	case path == "ca/install":
		var p caParams
		if err = decode(&p); err == nil {
			res, err = caInstall(p)
		}
	case strings.HasPrefix(path, "control/"):
		parts := strings.Split(path, "/")
		if len(parts) == 3 && r.Method == http.MethodPost {
			res, err = control(parts[1], parts[2])
		} else {
			err = fail("gebruik POST /v1/control/<root|ca>/<start|stop|restart>")
		}
	case strings.HasPrefix(path, "logs/"):
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		res, err = logs(strings.TrimPrefix(path, "logs/"), n)
	case path == "portal/reload":
		res, err = portalReload()
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var ae apiErr
		code := 500
		if errors.As(err, &ae) {
			code = 400
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func main() {
	log.SetFlags(0)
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
