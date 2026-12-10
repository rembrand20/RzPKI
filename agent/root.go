package main

// Root CA: installeren, aan/uit (met post-quantum versleuteling in rust), tekenen en CRL.
//
// De root-container heeft geen netwerk. Het volume (/vault) bevat alleen het versleutelde
// archief en de publieke vault-sleutel. De geopende root staat in tmpfs (/ca) en verdwijnt bij
// het stoppen. Versleutelen kan altijd (publieke sleutel); ontsleutelen alleen met de
// privésleutel die de beheerder bewaart. Zie containers/root/vault/main.go.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const rootQuadlet = `# Beheerd door rzpki-agent - root CA (offline: geen netwerk, standaard uit)
[Unit]
Description=Rz//PKI offline root CA

[Container]
Image=%s
ContainerName=rzpki-root
Network=none
# Alleen versleutelde data op schijf; de geopende root leeft in het geheugen.
Volume=rzpki-root:/vault:Z
Tmpfs=/ca:rw,size=64m,mode=0700
Tmpfs=/tmp:rw,size=16m,mode=1777
NoNewPrivileges=true
DropCapability=ALL
ReadOnly=true
`

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9 .()_-]{1,64}$`)
	urlRe  = regexp.MustCompile(`^https?://[A-Za-z0-9.:-]+$`)
	ncRe   = regexp.MustCompile(`^[A-Za-z0-9.,:;/_-]*$`)
	hexRe  = regexp.MustCompile(`^[0-9A-Fa-f]{1,64}$`)
	// root.crl voor de eerste root, root-g2.crl enz. voor een vervangende root
	crlNameRe = regexp.MustCompile(`^root(-g[0-9]{1,3})?\.crl$`)
)

// pending: net gegenereerde privésleutel, alleen in het geheugen van de agent tot de beheerder
// hem heeft gedownload en ter controle teruggegeven.
var pending struct {
	sync.Mutex
	key []byte
	fp  string
}

func setPending(key, fp string) {
	pending.Lock()
	defer pending.Unlock()
	wipe(pending.key)
	pending.key, pending.fp = []byte(key), fp
}

func clearPending() { setPending("", "") }

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func ensureRootQuadlet() error {
	if err := writeFile(filepath.Join(quadletDir, "rzpki-root.container"), fmt.Sprintf(rootQuadlet, rootImage), 0o644); err != nil {
		return err
	}
	return unitCtl("daemon-reload", "")
}

func rootRunning() bool { return containerState("rzpki-root") == "running" }

func startRootContainer() error {
	if rootRunning() {
		return nil
	}
	if err := ensureRootQuadlet(); err != nil {
		return err
	}
	if err := unitCtl("start", "rzpki-root.service"); err != nil {
		return err
	}
	for i := 0; i < 30 && !rootRunning(); i++ {
		time.Sleep(time.Second)
	}
	if !rootRunning() {
		return fail("de root-container start niet")
	}
	return nil
}

func stopRootContainer() error {
	if containerState("rzpki-root") == "absent" {
		return nil
	}
	if err := unitCtl("stop", "rzpki-root.service"); err != nil {
		return err
	}
	for i := 0; i < 20 && rootRunning(); i++ {
		time.Sleep(500 * time.Millisecond)
	}
	return nil
}

// ------------------------------------------------------------------ vault (in de container)
type vaultInfo struct {
	Vault       bool   `json:"vault"`  // versleuteld archief aanwezig
	Plain       bool   `json:"plain"`  // root geopend (in tmpfs)
	Legacy      bool   `json:"legacy"` // oude onversleutelde root in het volume
	Pending     bool   `json:"pending"`
	Fingerprint string `json:"fingerprint,omitempty"`
	PendingFP   string `json:"pending_fingerprint,omitempty"`
	SealedAt    int64  `json:"sealed_at,omitempty"`
}

func vault(cmd, stdin string) (string, error) {
	return containerExec("rzpki-root", stdin, nil, "rzpki-vault", cmd)
}

func vaultCall(cmd, stdin string) (vaultInfo, error) {
	var vi vaultInfo
	out, err := vault(cmd, stdin)
	if err != nil {
		return vi, err
	}
	_ = json.Unmarshal([]byte(out), &vi)
	cacheVault(vi)
	return vi, nil
}

func cacheVault(vi vaultInfo) {
	b, _ := json.Marshal(vi)
	_ = writeFile(filepath.Join(stateDir, "vault.json"), string(b), 0o600)
}

// liveVault leest de vault-status uit de draaiende container; anders de laatst bekende.
func liveVault() vaultInfo {
	if rootRunning() {
		if vi, err := vaultCall("info", ""); err == nil {
			return vi
		}
	}
	var vi vaultInfo
	if b, err := os.ReadFile(filepath.Join(stateDir, "vault.json")); err == nil {
		_ = json.Unmarshal(b, &vi)
	} else if b, err := os.ReadFile(filepath.Join(stateDir, "root-status.json")); err == nil {
		// Bijgewerkt vanaf een versie zonder vault: root bestaat maar is nog onversleuteld.
		var st struct {
			Installed bool `json:"installed"`
		}
		if json.Unmarshal(b, &st) == nil && st.Installed {
			vi.Legacy = true
		}
	}
	vi.Plain = vi.Plain && rootRunning()
	return vi
}

func rootExec(stdin string, env []string, args ...string) (string, error) {
	return containerExec("rzpki-root", stdin, env, "rzpki-root", args...)
}

func cacheRootStatus() {
	if !rootRunning() {
		return
	}
	out, err := rootExec("", nil, "status")
	// alleen bewaren als de root geopend is; een dichte vault geeft "installed":false
	if err == nil && strings.Contains(out, `"installed":true`) {
		_ = writeFile(filepath.Join(stateDir, "root-status.json"), out, 0o600)
	}
}

func rootStatus() map[string]any {
	cacheRootStatus()
	res := map[string]any{"installed": false}
	if b, err := os.ReadFile(filepath.Join(stateDir, "root-status.json")); err == nil {
		_ = json.Unmarshal(b, &res)
	}
	vi := liveVault()
	pending.Lock()
	hasPending := len(pending.key) > 0
	pending.Unlock()
	res["running"] = rootRunning()
	res["vault"] = vi
	res["pending_key_available"] = hasPending
	if vi.Vault || vi.Legacy {
		res["installed"] = true
	}
	return res
}

// ------------------------------------------------------------------ parameters
type rootParams struct {
	Passphrase       string `json:"passphrase"`
	VaultKey         string `json:"vault_key"`
	CN               string `json:"cn"`
	O                string `json:"o"`
	C                string `json:"c"`
	Days             int    `json:"days"`
	KeyType          string `json:"key_type"`
	IntermediateDays int    `json:"intermediate_days"`
	CRLDays          int    `json:"crl_days"`
	PublishBaseURL   string `json:"publish_base_url"`
	NameConstraints  string `json:"name_constraints"`
	CRLName          string `json:"crl_name"`
	Backup           bool   `json:"backup"`
	CSR              string `json:"csr"`
	Serial           string `json:"serial"`
}

func (p rootParams) env() ([]string, error) {
	var a []string
	add := func(k, v string) { a = append(a, k+"_IN="+v) }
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
	a = append(a, "NAME_CONSTRAINTS_IN="+p.NameConstraints)
	if p.CRLName != "" {
		if !crlNameRe.MatchString(p.CRLName) {
			return nil, fail("ongeldige CRL-naam")
		}
		add("ROOT_CRL_NAME", p.CRLName)
	}
	return a, nil
}

func checkPass(p string) error {
	if len(p) < 12 || strings.ContainsAny(p, "\n\r") {
		return fail("passphrase moet minimaal 12 tekens zijn (zonder regeleinden)")
	}
	return nil
}

func checkVaultKey(k string) error {
	if len(k) > 8192 || !strings.Contains(k, "-----BEGIN RZPKI VAULT KEY-----") {
		return fail("dit is geen Rz//PKI root-sleutel (verwacht '-----BEGIN RZPKI VAULT KEY-----')")
	}
	return nil
}

// ------------------------------------------------------------------ openen / sluiten
// openRoot start de container (zonder netwerk) en ontsleutelt de root naar tmpfs.
func openRoot(key string) error {
	if err := startRootContainer(); err != nil {
		return err
	}
	vi := liveVault()
	if vi.Plain {
		return nil
	}
	if !vi.Vault {
		return fail("er is geen versleutelde root gevonden")
	}
	if err := checkVaultKey(key); err != nil {
		return err
	}
	if _, err := vaultCall("open", key); err != nil {
		return err
	}
	cacheRootStatus()
	return nil
}

// sealIfActive versleutelt de geopende root opnieuw (na elke wijziging) als er een actieve sleutel is.
func sealIfActive() error {
	vi := liveVault()
	if !vi.Plain || vi.Fingerprint == "" {
		return nil
	}
	_, err := vaultCall("seal", "")
	return err
}

// withRoot: voer fn uit op een geopende root. Stond hij uit, dan wordt hij met de sleutel geopend
// en daarna weer versleuteld en uitgezet. Mislukt het versleutelen, dan blijft de root aan
// (anders zou de wijziging verloren gaan).
func withRoot(key string, fn func() (string, error)) (string, error) {
	was := rootRunning() && liveVault().Plain
	if !was {
		if strings.TrimSpace(key) == "" {
			return "", fail("de root CA staat uit: geef de root-sleutel (.key-bestand) op om hem tijdelijk te openen")
		}
		if err := openRoot(key); err != nil {
			if !was {
				_ = stopRootContainer()
			}
			return "", err
		}
	}
	out, err := fn()
	if serr := sealIfActive(); serr != nil {
		return out, fail("de actie is gelukt, maar opnieuw versleutelen mislukte (de root blijft aan): %v", serr)
	}
	cacheRootStatus() // vóór het uitzetten, anders is de status niet meer leesbaar
	if !was {
		_ = stopRootContainer()
	}
	return out, err
}

// ------------------------------------------------------------------ acties
func rootInstall(p rootParams) (any, error) {
	if err := checkPass(p.Passphrase); err != nil {
		return nil, err
	}
	if p.KeyType != "rsa4096" && p.KeyType != "ec384" {
		return nil, fail("sleuteltype moet rsa4096 of ec384 zijn")
	}
	env, err := p.env()
	if err != nil {
		return nil, err
	}
	if vi := liveVault(); vi.Vault || vi.Legacy || vi.Plain {
		return nil, fail("er bestaat al een root CA")
	}
	if err := startRootContainer(); err != nil {
		return nil, err
	}
	if vi, err := vaultCall("info", ""); err != nil || vi.Vault || vi.Legacy {
		_ = stopRootContainer()
		if err != nil {
			return nil, err
		}
		return nil, fail("er bestaat al een root CA in het volume")
	}
	cert, err := rootExec(p.Passphrase+"\n", env, "init")
	if err != nil {
		_ = stopRootContainer()
		return nil, err
	}
	if _, err := parseCert(cert); err != nil {
		return nil, err
	}
	cacheRootStatus()
	fp, err := newPendingKey()
	if err != nil {
		return nil, err
	}
	// De root blijft aan (alleen in het geheugen) tot de beheerder de sleutel heeft gecontroleerd.
	return map[string]any{"cert": cert, "fingerprint": fp, "status": rootStatus()}, nil
}

func newPendingKey() (string, error) {
	if !rootRunning() || !liveVault().Plain {
		return "", fail("de root moet aan staan om een nieuwe sleutel te maken")
	}
	out, err := vault("keygen", "")
	if err != nil {
		return "", err
	}
	var k struct {
		Key         string `json:"key"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(out), &k); err != nil || k.Key == "" {
		return "", fail("sleutel maken mislukt")
	}
	setPending(k.Key, k.Fingerprint)
	_, _ = vaultCall("info", "")
	return k.Fingerprint, nil
}

func rootNewKey() (any, error) {
	fp, err := newPendingKey()
	if err != nil {
		return nil, err
	}
	return map[string]any{"fingerprint": fp}, nil
}

func rootPendingKey() (any, error) {
	pending.Lock()
	defer pending.Unlock()
	if len(pending.key) == 0 {
		return nil, fail("er is geen nieuwe sleutel beschikbaar (de agent is mogelijk herstart): maak een nieuwe sleutel")
	}
	return map[string]any{"key": string(pending.key), "fingerprint": pending.fp}, nil
}

func rootVerify(p rootParams) (any, error) {
	if err := checkVaultKey(p.VaultKey); err != nil {
		return nil, err
	}
	if !rootRunning() || !liveVault().Plain {
		return nil, fail("de root staat niet aan")
	}
	vi, err := vaultCall("commit", p.VaultKey)
	if err != nil {
		return nil, err
	}
	clearPending()
	return map[string]any{"vault": vi}, nil
}

func rootSign(p rootParams) (any, error) {
	if err := checkPass(p.Passphrase); err != nil {
		return nil, err
	}
	if _, err := parseCSR(p.CSR); err != nil {
		return nil, err
	}
	env, err := p.env()
	if err != nil {
		return nil, err
	}
	out, err := withRoot(p.VaultKey, func() (string, error) { return rootExec(p.Passphrase+"\n"+p.CSR, env, "sign") })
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
	out, err := withRoot(p.VaultKey, func() (string, error) { return rootExec(p.Passphrase+"\n", nil, args...) })
	if err != nil {
		return nil, err
	}
	return map[string]any{"crl": out, "status": rootStatus()}, nil
}

// rootArchive zet de huidige root opzij (zie rzpki-vault archive), voor het vervangen van een root waarvan
// de passphrase kwijt is. Met backup=true wordt eerst een volledige backup gemaakt (als er een herstelsleutel is).
func rootArchive(p rootParams) (any, error) {
	if vi := liveVault(); !vi.Vault && !vi.Legacy && !vi.Plain {
		return nil, fail("er is geen root om te vervangen")
	}
	res := map[string]any{}
	if p.Backup {
		if pub, err := loadBackupPub(); err == nil {
			unlock, err := backupLock()
			if err != nil {
				return nil, err
			}
			name, err := backupToDir(pub, "full", "voor-rootwissel")
			unlock()
			if err != nil {
				return nil, fail("vangnet-backup mislukt, er is niets veranderd: %v", err)
			}
			res["backup"] = name
		}
	}
	if err := startRootContainer(); err != nil {
		return nil, err
	}
	out, err := vault("archive", "")
	if err != nil {
		return nil, err
	}
	var a struct {
		Archive string `json:"archive"`
	}
	_ = json.Unmarshal([]byte(out), &a)
	res["archive"] = a.Archive
	clearPending()
	_ = stopRootContainer() // tmpfs leeg
	for _, f := range []string{"vault.json", "root-status.json"} {
		_ = os.Remove(filepath.Join(stateDir, f))
	}
	return res, nil
}

// ------------------------------------------------------------------ achtergrondtaken met voortgang
type job struct {
	mu      sync.Mutex
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Steps   []string `json:"steps"`
	Current int      `json:"current"`
	Done    bool     `json:"done"`
	Error   string   `json:"error,omitempty"`
	Started int64    `json:"started"`
}

var (
	jobs   = map[string]*job{}
	jobsMu sync.Mutex
)

func (j *job) step(i int) {
	j.mu.Lock()
	j.Current = i
	j.mu.Unlock()
}

func (j *job) setSteps(s []string) {
	j.mu.Lock()
	j.Steps = s
	j.mu.Unlock()
}

func (j *job) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	pct := 0
	if j.Done && j.Error == "" {
		pct = 100
	} else if len(j.Steps) > 0 {
		pct = j.Current * 100 / len(j.Steps)
	}
	return map[string]any{"id": j.ID, "title": j.Title, "steps": j.Steps, "current": j.Current, "done": j.Done,
		"error": j.Error, "percent": pct, "elapsed": time.Now().Unix() - j.Started}
}

// startJob: de aanroeper heeft de actie-lock (mu) al; die wordt vrijgegeven als de taak klaar is.
func startJob(title string, steps []string, fn func(j *job) error) map[string]any {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	j := &job{ID: hex.EncodeToString(b), Title: title, Steps: steps, Started: time.Now().Unix()}
	jobsMu.Lock()
	for id, o := range jobs { // oude taken opruimen
		if time.Now().Unix()-o.Started > 3600 {
			delete(jobs, id)
		}
	}
	jobs[j.ID] = j
	jobsMu.Unlock()
	go func() {
		defer mu.Unlock()
		err := fn(j)
		j.mu.Lock()
		j.Done = true
		if err != nil {
			j.Error = err.Error()
		} else {
			j.Current = len(j.Steps)
		}
		j.mu.Unlock()
		cacheRootStatus()
	}()
	return map[string]any{"job": j.ID}
}

func jobStatus(id string) (any, error) {
	jobsMu.Lock()
	j := jobs[id]
	jobsMu.Unlock()
	if j == nil {
		return nil, fail("onbekende taak")
	}
	return j.snapshot(), nil
}

// rootStartJob zet de root aan: container starten en ontsleutelen in het geheugen.
// Is er nog een oude, onversleutelde root, dan wordt die ingelezen en krijgt hij een sleutel.
func rootStartJob(p rootParams) (any, error) {
	vi := liveVault()
	if !vi.Legacy || vi.Vault {
		if err := checkVaultKey(p.VaultKey); err != nil {
			return nil, err
		}
	}
	steps := []string{"Root-container starten (zonder netwerk)", "Sleutel controleren",
		"Root ontsleutelen in het geheugen (ML-KEM-1024 + X25519)", "Root-database controleren"}
	return startJob("Root CA aanzetten", steps, func(j *job) error {
		j.step(0)
		if err := startRootContainer(); err != nil {
			return err
		}
		live, err := vaultCall("info", "")
		if err != nil {
			return err
		}
		if live.Legacy && !live.Vault {
			j.setSteps([]string{"Root-container starten (zonder netwerk)", "Onversleutelde root inlezen in het geheugen",
				"Nieuwe post-quantum sleutel maken (ML-KEM-1024 + X25519)"})
			j.step(1)
			if _, err := vaultCall("migrate", ""); err != nil {
				return err
			}
			j.step(2)
			_, err := newPendingKey()
			return err
		}
		if live.Plain {
			return nil // was al geopend
		}
		j.step(1)
		if _, err := vault("check", p.VaultKey); err != nil {
			_ = stopRootContainer()
			return err
		}
		j.step(2)
		if _, err := vaultCall("open", p.VaultKey); err != nil {
			_ = stopRootContainer()
			return err
		}
		j.step(3)
		out, err := rootExec("", nil, "status")
		if err != nil || !strings.Contains(out, `"installed":true`) {
			_ = stopRootContainer()
			return fail("de ontsleutelde root is niet compleet")
		}
		cacheRootStatus()
		return nil
	}), nil
}

// rootStopJob zet de root uit: versleutelen, archief controleren, container (en tmpfs) weg.
func rootStopJob() (any, error) {
	vi := liveVault()
	if vi.Plain && vi.Fingerprint == "" {
		return nil, fail("de root heeft nog geen gecontroleerde sleutel: download en controleer eerst de root-sleutel, anders gaat de root verloren")
	}
	steps := []string{"Root-data versleutelen (ML-KEM-1024 + X25519)", "Versleuteld archief controleren",
		"Root-container stoppen en geheugen wissen"}
	return startJob("Root CA uitzetten", steps, func(j *job) error {
		if rootRunning() {
			j.step(0)
			live, err := vaultCall("info", "")
			if err != nil {
				return err
			}
			if live.Plain {
				if live.Pending {
					// een niet-gecontroleerde nieuwe sleutel vervalt; de actieve sleutel blijft geldig
					if _, err := vault("discard", ""); err != nil {
						return err
					}
					clearPending()
				}
				if _, err := vaultCall("seal", ""); err != nil {
					return err
				}
			}
			j.step(1)
			if _, err := vaultCall("verify-archive", ""); err != nil {
				return err
			}
		}
		j.step(2)
		if err := stopRootContainer(); err != nil {
			return err
		}
		if rootRunning() {
			return fail("de root-container stopt niet")
		}
		return nil
	}), nil
}
