// rzpki - command line client voor het Rz//PKI-portal (Linux en Windows).
//
//	rzpki config  --server https://pki.example --token rzp_...   (haalt root op, vraagt fingerprint te bevestigen)
//	rzpki trust                                                  (root CA in de OS-trust store zetten)
//	rzpki request --type web --cn host.example --san host.example,10.0.0.5 [--out DIR] [--wait]
//	rzpki request ... --store [--user]                           (Windows: sleutel in de certstore via certreq)
//	rzpki status  <id>
//	rzpki fetch   <id> [--out DIR] [--store]
//	rzpki list
//	rzpki deploy add|run|list|remove|profiles|timer         (zie deploy.go)
//	rzpki ssh login|host|trust                              (zie ssh.go)
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

// ------------------------------------------------------------------ config
type config struct {
	Server string `json:"server"`
	Token  string `json:"token"`
	Root   string `json:"root_pem"`
	// Vorige root, na een rootwissel in het portal: blijft vertrouwd zolang apps nog een oud certificaat serveren.
	PrevRoot string `json:"root_prev_pem,omitempty"`
}

// trustPEM is de huidige root plus (na een rootwissel) de vorige.
func (c *config) trustPEM() string {
	return strings.TrimSpace(c.Root) + "\n" + strings.TrimSpace(c.PrevRoot) + "\n"
}

// syncRoot haalt de huidige root op bij het portal (via de al vertrouwde verbinding). Is die vervangen,
// dan wordt de nieuwe bewaard en de vorige onthouden; anders faalt elke controle na een rootwissel.
func syncRoot(cfg *config) {
	var ca struct {
		Root string `json:"root"`
	}
	if newClient(cfg).do("GET", "/api/v1/ca", nil, &ca) != nil {
		return
	}
	nr := strings.TrimSpace(ca.Root)
	if nr == "" || nr == strings.TrimSpace(cfg.Root) {
		return
	}
	b, _ := pem.Decode([]byte(nr))
	if b == nil {
		return
	}
	if crt, err := x509.ParseCertificate(b.Bytes); err != nil || !crt.IsCA {
		return
	}
	cfg.PrevRoot, cfg.Root = cfg.Root, nr+"\n"
	if err := saveConfig(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "Let op: het portal heeft een nieuwe root, maar de config kon niet worden bijgewerkt:", err)
		return
	}
	fmt.Fprintln(os.Stderr, "Het portal heeft een nieuwe root; config bijgewerkt (de vorige blijft voorlopig vertrouwd).")
}

func isAdmin() bool {
	if runtime.GOOS == "windows" {
		return exec.Command("net", "session").Run() == nil
	}
	return os.Geteuid() == 0
}

func configDir() string {
	if runtime.GOOS == "windows" {
		if isAdmin() {
			return filepath.Join(os.Getenv("ProgramData"), "rzpki")
		}
		return filepath.Join(os.Getenv("APPDATA"), "rzpki")
	}
	if isAdmin() {
		return "/etc/rzpki"
	}
	d, _ := os.UserConfigDir()
	return filepath.Join(d, "rzpki")
}

func loadConfig() (*config, error) {
	b, err := os.ReadFile(filepath.Join(configDir(), "config.json"))
	if err != nil {
		return nil, errors.New("nog niet geconfigureerd: draai eerst 'rzpki config --server https://... --token rzp_...'")
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func saveConfig(c *config) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(configDir(), "config.json"), b, 0o600)
}

// ------------------------------------------------------------------ HTTP
type client struct {
	cfg  *config
	http *http.Client
}

func newClient(cfg *config) *client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(cfg.trustPEM()))
	return &client{cfg: cfg, http: &http.Client{Timeout: 60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}
}

type apiRequest struct {
	ID          int             `json:"id"`
	Kind        string          `json:"kind"`
	CN          string          `json:"cn"`
	SANs        json.RawMessage `json:"sans"`
	Status      string          `json:"status"`
	Serial      *string         `json:"serial"`
	Error       *string         `json:"error"`
	Certificate *string         `json:"certificate"`
	Chain       *string         `json:"chain"`
	CreatedAt   int64           `json:"created_at"`
}

func (c *client) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, strings.TrimRight(c.cfg.Server, "/")+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "rzpki-cli/"+version)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return fmt.Errorf("portal: %s (HTTP %d)", e.Error, res.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// ------------------------------------------------------------------ commando's
func cmdConfig(args []string) error {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	server := fs.String("server", "", "portal-URL, bijv. https://pki.thuis.example.nl")
	token := fs.String("token", "", "API-token (maak er een in het portal onder ACME & CLI → API-tokens)")
	fp := fs.String("fingerprint", "", "verwachte SHA-256 fingerprint van de root (niet-interactief)")
	_ = fs.Parse(args)
	if *server == "" || *token == "" {
		return errors.New("--server en --token zijn verplicht")
	}
	if !strings.HasPrefix(*token, "rzp_") {
		return errors.New("token moet met rzp_ beginnen")
	}
	srv := strings.TrimRight(*server, "/")
	devHTTP := os.Getenv("RZPKI_DEV_ALLOW_HTTP") == "1" && strings.HasPrefix(srv, "http://") // alleen voor ontwikkeling
	if !strings.HasPrefix(srv, "https://") && !devHTTP {
		srv = "https://" + strings.TrimPrefix(srv, "http://")
	}
	host := strings.TrimPrefix(strings.TrimPrefix(srv, "https://"), "http://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, e := net.SplitHostPort(host); e == nil && !devHTTP {
		host = h // de publieke CA-bestanden staan altijd op poort 80
	}
	// Root via HTTP ophalen (bootstrap) en fingerprint laten bevestigen
	res, err := (&http.Client{Timeout: 20 * time.Second}).Get("http://" + host + "/ca/root.pem")
	if err != nil {
		return fmt.Errorf("root ophalen mislukt: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("root ophalen mislukt: HTTP %d (is de root CA al geïnstalleerd?)", res.StatusCode)
	}
	rootPEM, _ := io.ReadAll(res.Body)
	blk, _ := pem.Decode(rootPEM)
	if blk == nil {
		return errors.New("geen root-certificaat ontvangen; is de PKI al geïnstalleerd?")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(cert.Raw)
	got := strings.ToUpper(hex.EncodeToString(sum[:]))
	fmt.Printf("Root CA:     %s\nSHA-256:     %s\n", cert.Subject, colonHex(got))
	want := strings.ToUpper(strings.NewReplacer(":", "", " ", "").Replace(*fp))
	if want != "" {
		if want != got {
			return errors.New("fingerprint komt NIET overeen — afgebroken")
		}
	} else {
		fmt.Print("Komt deze fingerprint overeen met die in het portal (PKI-pagina)? [j/N] ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "j" && a != "ja" && a != "y" && a != "yes" {
			return errors.New("afgebroken")
		}
	}
	cfg := &config{Server: srv, Token: *token, Root: string(rootPEM)}
	var me struct {
		Username    string `json:"username"`
		Token       string `json:"token"`
		AutoApprove bool   `json:"auto_approve"`
	}
	if err := newClient(cfg).do("GET", "/api/v1/me", nil, &me); err != nil {
		return err
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("OK: ingelogd als %s (token %q, auto-goedkeuren: %v)\nConfig: %s\n", me.Username, me.Token, me.AutoApprove,
		filepath.Join(configDir(), "config.json"))
	return nil
}

func colonHex(h string) string {
	var p []string
	for i := 0; i+2 <= len(h); i += 2 {
		p = append(p, h[i:i+2])
	}
	return strings.Join(p, ":")
}

func cmdTrust(args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if !isAdmin() {
		return errors.New("draai als root/administrator om de trust store te wijzigen")
	}
	tmp := filepath.Join(os.TempDir(), "rzpki-root.crt")
	if err := os.WriteFile(tmp, []byte(cfg.Root), 0o644); err != nil {
		return err
	}
	switch {
	case runtime.GOOS == "windows":
		return run("certutil", "-addstore", "-f", "Root", tmp)
	case dirExists("/etc/pki/ca-trust/source/anchors"):
		if err := copyFile(tmp, "/etc/pki/ca-trust/source/anchors/rzpki-root.crt"); err != nil {
			return err
		}
		return run("update-ca-trust")
	case dirExists("/usr/local/share/ca-certificates"):
		if err := copyFile(tmp, "/usr/local/share/ca-certificates/rzpki-root.crt"); err != nil {
			return err
		}
		return run("update-ca-certificates")
	}
	return errors.New("onbekende Linux-distributie; installeer " + tmp + " handmatig")
}

type apiTemplate struct {
	ID          int             `json:"id"`
	Code        string          `json:"code"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Days        int             `json:"days"`
	MaxDays     int             `json:"max_days"`
	EKU         []string        `json:"eku"`
	KeyTypes    []string        `json:"key_types"`
	KeyDefault  string          `json:"key_default"`
	KeySource   string          `json:"key_source"`
	Approval    string          `json:"approval"`
	Domains     []string        `json:"domains"`
	SAN         map[string]bool `json:"san"`
	WinNoExport bool            `json:"win_noexport"`
}

func templates(c *client) ([]apiTemplate, error) {
	var ts []apiTemplate
	err := c.do("GET", "/api/v1/templates", nil, &ts)
	return ts, err
}

func cmdTemplates() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ts, err := templates(newClient(cfg))
	if err != nil {
		return err
	}
	for _, t := range ts {
		auto := ""
		if t.Approval == "auto" {
			auto = ", direct uitgegeven"
		}
		fmt.Printf("%-12s %s\n             %s\n             %s · %d dagen (max %d) · sleutel %s%s\n",
			t.Code, t.Name, t.Description, strings.Join(t.EKU, "+"), t.Days, t.MaxDays, strings.Join(t.KeyTypes, "/"), auto)
		if len(t.Domains) > 0 {
			fmt.Printf("             alleen %s\n", strings.Join(t.Domains, ", "))
		}
	}
	return nil
}

func cmdRequest(args []string) error {
	fs := flag.NewFlagSet("request", flag.ExitOnError)
	tplName := fs.String("template", "", "template-code (zie: rzpki templates), standaard web")
	kind := fs.String("type", "", "verouderd: hetzelfde als --template")
	days := fs.Int("days", 0, "geldigheid in dagen (standaard die van het template)")
	cn := fs.String("cn", "", "Common Name")
	sans := fs.String("san", "", "SAN's, komma-gescheiden (DNS, IP, e-mail). Leeg = CN (als het template dat doet)")
	keyType := fs.String("key", "", "ec256 | ec384 | rsa2048 | rsa3072 | rsa4096 (standaard die van het template)")
	out := fs.String("out", ".", "map voor sleutel en certificaten (Linux/PEM-modus)")
	note := fs.String("note", "", "notitie voor de goedkeurder")
	wait := fs.Bool("wait", false, "wachten tot de aanvraag is goedgekeurd")
	timeout := fs.Duration("timeout", 30*time.Minute, "maximale wachttijd met --wait")
	store := fs.Bool("store", false, "Windows: sleutel in de certificaatstore maken (certreq)")
	user := fs.Bool("user", false, "Windows: CurrentUser-store i.p.v. LocalMachine (bijv. code signing)")
	_ = fs.Parse(args)
	code := *tplName
	if code == "" {
		code = *kind
	}
	if code == "" {
		code = "web"
	}
	if *cn == "" {
		return errors.New("--cn is verplicht")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	ts, err := templates(c)
	if err != nil {
		return err
	}
	var t *apiTemplate
	var codes []string
	for i := range ts {
		codes = append(codes, ts[i].Code)
		if ts[i].Code == code {
			t = &ts[i]
		}
	}
	if t == nil {
		return fmt.Errorf("onbekend template %q; beschikbaar: %s", code, strings.Join(codes, ", "))
	}
	if t.KeySource == "portal" {
		return fmt.Errorf("bij template %q maakt het portal de sleutel; vraag dit certificaat aan in het portal", code)
	}
	if *keyType == "" {
		*keyType = t.KeyDefault
	}
	dns, ips, emails, err := splitSANs(*sans)
	if err != nil {
		return err
	}
	if t.SAN["cn_as_san"] && !strings.ContainsAny(*cn, " ,;") {
		if d, i, e, err := splitSANs(*cn); err == nil {
			if t.SAN["dns"] && len(d) > 0 && !contains(dns, d[0]) {
				dns = append(d, dns...)
			}
			if t.SAN["ip"] && len(i) > 0 && !containsIP(ips, i[0]) {
				ips = append(i, ips...)
			}
			if t.SAN["email"] && len(e) > 0 && !contains(emails, e[0]) {
				emails = append(e, emails...)
			}
		}
	}
	if t.SAN["required"] && len(dns)+len(ips)+len(emails) == 0 {
		return fmt.Errorf("template %q heeft minimaal één SAN nodig (--san)", code)
	}
	signOnly := true
	for _, e := range t.EKU {
		if e != "codeSigning" && e != "timeStamping" {
			signOnly = false
		}
	}
	name := fileName(*cn)

	var csrPEM []byte
	if *store {
		if runtime.GOOS != "windows" {
			return errors.New("--store werkt alleen op Windows")
		}
		csrPEM, err = winCreateRequest(*cn, dns, ips, emails, *keyType, *user, signOnly, !t.WinNoExport)
	} else {
		csrPEM, err = createKeyAndCSR(*out, name, *cn, dns, ips, emails, *keyType)
	}
	if err != nil {
		return err
	}
	var r apiRequest
	body := map[string]any{"template": code, "csr": string(csrPEM), "note": *note}
	if *days > 0 {
		body["days"] = *days
	}
	if err := c.do("POST", "/api/v1/requests", body, &r); err != nil {
		return err
	}
	fmt.Printf("Aanvraag #%d ingediend (status: %s)\n", r.ID, r.Status)
	if !*store {
		_ = os.WriteFile(filepath.Join(*out, name+".request"), []byte(strconv.Itoa(r.ID)+"\n"), 0o644)
	}
	if r.Status == "pending" && *wait {
		fmt.Print("Wachten op goedkeuring")
		end := time.Now().Add(*timeout)
		for r.Status == "pending" && time.Now().Before(end) {
			time.Sleep(10 * time.Second)
			fmt.Print(".")
			if err := c.do("GET", fmt.Sprintf("/api/v1/requests/%d", r.ID), nil, &r); err != nil {
				return err
			}
		}
		fmt.Println()
	}
	return finish(cfg, &r, *out, name, *store, *user)
}

func finish(cfg *config, r *apiRequest, out, name string, store, user bool) error {
	switch r.Status {
	case "issued":
	case "pending":
		fmt.Printf("Nog niet goedgekeurd. Haal later op met: rzpki fetch %d%s\n", r.ID, map[bool]string{true: " --store", false: " --out " + out}[store])
		os.Exit(2)
	default:
		msg := ""
		if r.Error != nil {
			msg = ": " + *r.Error
		}
		return fmt.Errorf("aanvraag #%d is %s%s", r.ID, r.Status, msg)
	}
	cert, chain := deref(r.Certificate), deref(r.Chain)
	if store {
		return winAccept(cert, chain, user)
	}
	files := map[string]string{name + ".crt": cert, name + ".chain.pem": chain + cfg.Root,
		name + ".fullchain.pem": strings.TrimSpace(cert) + "\n" + chain}
	for f, c := range files {
		if err := os.WriteFile(filepath.Join(out, f), []byte(c), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("Uitgegeven (serial %s). Bestanden in %s:\n  %s.key  %s.crt  %s.fullchain.pem  %s.chain.pem\n",
		deref(r.Serial), out, name, name, name, name)
	return nil
}

func cmdFetch(args []string) error {
	id, rest, err := idArg(args)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	out := fs.String("out", ".", "map")
	store := fs.Bool("store", false, "Windows: in certstore installeren (certreq -accept)")
	user := fs.Bool("user", false, "Windows: CurrentUser-store")
	_ = fs.Parse(rest)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	syncRoot(cfg)
	var r apiRequest
	if err := newClient(cfg).do("GET", fmt.Sprintf("/api/v1/requests/%d", id), nil, &r); err != nil {
		return err
	}
	return finish(cfg, &r, *out, fileName(r.CN), *store, *user)
}

func cmdStatus(args []string) error {
	id, _, err := idArg(args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	var r apiRequest
	if err := newClient(cfg).do("GET", fmt.Sprintf("/api/v1/requests/%d", id), nil, &r); err != nil {
		return err
	}
	fmt.Printf("#%d  %s  %s  %s  serial=%s\n", r.ID, r.Kind, r.CN, r.Status, deref(r.Serial))
	return nil
}

func cmdList() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	var rs []apiRequest
	if err := newClient(cfg).do("GET", "/api/v1/requests", nil, &rs); err != nil {
		return err
	}
	fmt.Printf("%-6s %-7s %-10s %-17s %s\n", "ID", "TYPE", "STATUS", "DATUM", "CN")
	for _, r := range rs {
		fmt.Printf("%-6d %-7s %-10s %-17s %s\n", r.ID, r.Kind, r.Status, time.Unix(r.CreatedAt, 0).Format("2006-01-02 15:04"), r.CN)
	}
	return nil
}

// ------------------------------------------------------------------ sleutels & CSR (PEM-modus)
func createKeyAndCSR(out, name, cn string, dns []string, ips []net.IP, emails []string, kt string) ([]byte, error) {
	var key crypto.Signer
	var err error
	switch kt {
	case "ec256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048", "rsa3072", "rsa4096":
		bits, _ := strconv.Atoi(kt[3:])
		key, err = rsa.GenerateKey(rand.Reader, bits)
	default:
		return nil, errors.New("onbekend sleuteltype")
	}
	if err != nil {
		return nil, err
	}
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns, IPAddresses: ips, EmailAddresses: emails}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	keyFile := filepath.Join(out, name+".key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	_ = os.WriteFile(filepath.Join(out, name+".csr"), csr, 0o644)
	fmt.Printf("Sleutel: %s\n", keyFile)
	return csr, nil
}

// ------------------------------------------------------------------ Windows (certreq)
func winCreateRequest(cn string, dns []string, ips []net.IP, emails []string, kt string, user, code, exportable bool) ([]byte, error) {
	alg := map[string]string{"ec256": "KeyAlgorithm = ECDSA_P256", "ec384": "KeyAlgorithm = ECDSA_P384",
		"rsa2048": "KeyAlgorithm = RSA\nKeyLength = 2048", "rsa3072": "KeyAlgorithm = RSA\nKeyLength = 3072",
		"rsa4096": "KeyAlgorithm = RSA\nKeyLength = 4096"}[kt]
	if alg == "" {
		return nil, errors.New("onbekend sleuteltype")
	}
	machine := "TRUE"
	if user {
		machine = "FALSE"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Version]\nSignature=\"$Windows NT$\"\n\n[NewRequest]\nSubject = \"CN=%s\"\n%s\n", strings.ReplaceAll(cn, `"`, ""), alg)
	exp := "FALSE"
	if exportable {
		exp = "TRUE"
	}
	fmt.Fprintf(&b, "MachineKeySet = %s\nExportable = %s\nRequestType = PKCS10\nHashAlgorithm = SHA256\n", machine, exp)
	b.WriteString("ProviderName = \"Microsoft Software Key Storage Provider\"\n")
	if strings.HasPrefix(kt, "rsa") && !code {
		b.WriteString("KeyUsage = 0xa0\n") // digitalSignature + keyEncipherment
	} else {
		b.WriteString("KeyUsage = 0x80\n") // digitalSignature
	}
	if len(dns)+len(ips)+len(emails) > 0 {
		b.WriteString("\n[Extensions]\n2.5.29.17 = \"{text}\"\n")
		for _, d := range dns {
			fmt.Fprintf(&b, "_continue_ = \"dns=%s&\"\n", d)
		}
		for _, i := range ips {
			fmt.Fprintf(&b, "_continue_ = \"ipaddress=%s&\"\n", i)
		}
		for _, e := range emails {
			fmt.Fprintf(&b, "_continue_ = \"email=%s&\"\n", e)
		}
	}
	dir, _ := os.MkdirTemp("", "rzpki")
	inf, csr := filepath.Join(dir, "req.inf"), filepath.Join(dir, "req.csr")
	if err := os.WriteFile(inf, []byte(b.String()), 0o600); err != nil {
		return nil, err
	}
	args := []string{"-new", "-q", "-f"}
	if user {
		args = append(args, "-user")
	} else {
		args = append(args, "-machine")
	}
	if err := run("certreq", append(args, inf, csr)...); err != nil {
		return nil, fmt.Errorf("certreq -new mislukt (draai als administrator voor LocalMachine): %w", err)
	}
	return os.ReadFile(csr)
}

func winAccept(cert, chain string, user bool) error {
	dir, _ := os.MkdirTemp("", "rzpki")
	cf := filepath.Join(dir, "cert.cer")
	if err := os.WriteFile(cf, []byte(cert), 0o644); err != nil {
		return err
	}
	// intermediate in de 'CA'-store zetten
	for i, p := range splitPEM(chain) {
		f := filepath.Join(dir, fmt.Sprintf("ica%d.cer", i))
		_ = os.WriteFile(f, []byte(p), 0o644)
		_ = run("certutil", "-addstore", "-f", "CA", f)
	}
	args := []string{"-accept", "-q"}
	if user {
		args = append(args, "-user")
	} else {
		args = append(args, "-machine")
	}
	if err := run("certreq", append(args, cf)...); err != nil {
		return fmt.Errorf("certreq -accept mislukt (is de aanvraag op deze machine gemaakt?): %w", err)
	}
	blk, _ := pem.Decode([]byte(cert))
	if blk != nil {
		sum := sha1Thumb(blk.Bytes)
		store := `Cert:\LocalMachine\My`
		if user {
			store = `Cert:\CurrentUser\My`
		}
		fmt.Printf("Geïnstalleerd in %s, thumbprint %s\n", store, sum)
	}
	return nil
}

// ------------------------------------------------------------------ helpers
func splitSANs(s string) (dns []string, ips []net.IP, emails []string, err error) {
	dnsRe := regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if ip := net.ParseIP(t); ip != nil {
			ips = append(ips, ip)
		} else if _, e := mail.ParseAddress(t); e == nil && strings.Contains(t, "@") {
			emails = append(emails, t)
		} else if dnsRe.MatchString(t) {
			dns = append(dns, t)
		} else {
			return nil, nil, nil, fmt.Errorf("ongeldige SAN: %s", t)
		}
	}
	return
}

func splitPEM(s string) []string {
	var out []string
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		out = append(out, string(pem.EncodeToMemory(b)))
	}
}

func sha1Thumb(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func fileName(cn string) string {
	n := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(cn, "_")
	if n == "" {
		n = "cert"
	}
	return n
}

func idArg(args []string) (int, []string, error) {
	if len(args) == 0 {
		return 0, nil, errors.New("geef het aanvraagnummer op")
	}
	id, err := strconv.Atoi(strings.TrimPrefix(args[0], "#"))
	if err != nil {
		return 0, nil, errors.New("ongeldig aanvraagnummer")
	}
	return id, args[1:], nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func dirExists(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func usage() {
	fmt.Fprintf(os.Stderr, `rzpki %s - Rz//PKI command line client

Gebruik:
  rzpki config  --server https://pki.example --token rzp_... [--fingerprint SHA256]
  rzpki trust                          root CA in de trust store van dit systeem zetten
  rzpki templates                      templates die jij mag gebruiken
  rzpki request --template CODE --cn NAAM [--san a,b,ip] [--key ec256|rsa3072|...]
                [--days N] [--out MAP] [--wait] [--note TEKST]
                [--store [--user]]     Windows: sleutel in certstore via certreq
  rzpki status  <id>
  rzpki fetch   <id> [--out MAP] [--store [--user]]
  rzpki list
  rzpki deploy add NAAM --profile sonarr --container sonarr --cn sonarr.thuis.lan
                                       automatisch installeren en vernieuwen (SABnzbd, *arr, qBittorrent,
                                       NZBGet, Jellyfin, Tautulli, of losse PEM/PFX-bestanden)
  rzpki deploy run | list | remove NAAM | profiles | timer
  rzpki ssh login [--key PAD.pub] [--hours N]   kort geldig SSH-gebruikerscertificaat
  rzpki ssh host  [--name a,b] [--install]      hostcertificaat (+ sshd instellen, als root)
  rzpki ssh trust [--pattern '*.thuis.lan']     hostcertificaten vertrouwen (known_hosts)
  rzpki version

Exitcodes: 0 = ok/uitgegeven, 2 = nog pending, 1 = fout
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "config":
		err = cmdConfig(os.Args[2:])
	case "trust":
		err = cmdTrust(os.Args[2:])
	case "request":
		err = cmdRequest(os.Args[2:])
	case "templates":
		err = cmdTemplates()
	case "fetch":
		err = cmdFetch(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "list":
		err = cmdList()
	case "deploy":
		err = cmdDeploy(os.Args[2:])
	case "ssh":
		err = cmdSSH(os.Args[2:])
	case "version", "--version":
		fmt.Println("rzpki", version)
	default:
		usage()
		os.Exit(1)
	}
	var ec exitCode
	if errors.As(err, &ec) {
		os.Exit(int(ec))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FOUT:", err)
		os.Exit(1)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsIP(list []net.IP, ip net.IP) bool {
	for _, x := range list {
		if x.Equal(ip) {
			return true
		}
	}
	return false
}
