package main

// rzpki deploy: certificaten automatisch aanvragen, installeren, vernieuwen en controleren
// voor apps in Podman/Docker (SABnzbd, Sonarr, Radarr, ...) of als losse bestanden.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type deployment struct {
	Name       string   `json:"name"`
	Profile    string   `json:"profile"`
	Engine     string   `json:"engine,omitempty"`      // podman | docker | "" (geen container)
	Container  string   `json:"container,omitempty"`   // naam van de container
	RunAs      string   `json:"run_as,omitempty"`      // gebruiker van rootless podman
	Dir        string   `json:"dir"`                   // configmap op de host
	Mount      string   `json:"mount,omitempty"`       // dezelfde map in de container
	ConfigFile string   `json:"config_file,omitempty"` // appconfig op de host
	CN         string   `json:"cn"`
	SANs       []string `json:"sans,omitempty"`
	Template   string   `json:"template"`
	Key        string   `json:"key,omitempty"`
	Days       int      `json:"days,omitempty"`
	HTTPSPort  int      `json:"https_port,omitempty"` // poort in de container
	Verify     string   `json:"verify,omitempty"`     // host:poort om te controleren
	Reload     string   `json:"reload,omitempty"`     // eigen commando na installatie
	PfxPass    string   `json:"pfx_pass,omitempty"`

	RequestID  int    `json:"request_id,omitempty"`
	Serial     string `json:"serial,omitempty"`
	NotBefore  int64  `json:"not_before,omitempty"`
	NotAfter   int64  `json:"not_after,omitempty"`
	Pending    int    `json:"pending,omitempty"` // aanvraag die nog wacht op goedkeuring
	LastRun    int64  `json:"last_run,omitempty"`
	LastStatus string `json:"last_status,omitempty"` // ok | pending | error | warning
	LastMsg    string `json:"last_msg,omitempty"`
	Checked    string `json:"checked,omitempty"` // host:poort van de laatste controle
}

type deployState struct {
	Deployments []*deployment `json:"deployments"`
}

func statePath() string         { return filepath.Join(configDir(), "deploy.json") }
func pendingDir() string        { return filepath.Join(configDir(), "deploy") }
func (d *deployment) app() bool { return d.Profile != "pem" && d.Profile != "pfx" }

func loadState() (*deployState, error) {
	st := &deployState{}
	b, err := os.ReadFile(statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	return st, json.Unmarshal(b, st)
}

func saveState(st *deployState) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return writeAtomic(statePath(), b, 0o600, -1, -1)
}

func (st *deployState) find(name string) *deployment {
	for _, d := range st.Deployments {
		if d.Name == name {
			return d
		}
	}
	return nil
}

// lock voorkomt dat de timer en een handmatige run tegelijk draaien.
func lockState() (func(), error) {
	_ = os.MkdirAll(configDir(), 0o700)
	p := filepath.Join(configDir(), "deploy.lock")
	for i := 0; i < 2; i++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(p) }, nil
		}
		if fi, e := os.Stat(p); e == nil && time.Since(fi.ModTime()) > time.Hour {
			os.Remove(p) // achtergebleven na een crash
			continue
		}
		break
	}
	return nil, errors.New("er draait al een 'rzpki deploy' (" + p + ")")
}

// ------------------------------------------------------------------ containers
type engine struct {
	bin  string
	user string // rootless podman van een andere gebruiker (als root)
	uid  string
}

func (e engine) cmd(args ...string) *exec.Cmd {
	var c *exec.Cmd
	if e.user != "" {
		c = exec.Command("runuser", append([]string{"-u", e.user, "--", "env", "XDG_RUNTIME_DIR=/run/user/" + e.uid, e.bin}, args...)...)
		c.Dir = "/"
	} else {
		c = exec.Command(e.bin, args...)
	}
	return c
}

func (e engine) out(args ...string) ([]byte, error) {
	c := e.cmd(args...)
	var stderr strings.Builder
	c.Stderr = &stderr
	b, err := c.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return b, fmt.Errorf("%s %s: %s", e.bin, strings.Join(args, " "), msg)
	}
	return b, nil
}

func (e engine) String() string {
	if e.user != "" {
		return e.bin + " (gebruiker " + e.user + ")"
	}
	return e.bin
}

type ctrPort struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

type ctrInfo struct {
	Name      string `json:"Name"`
	ImageName string `json:"ImageName"`
	Config    struct {
		Image string   `json:"Image"`
		Env   []string `json:"Env"`
	} `json:"Config"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
	HostConfig struct {
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]ctrPort `json:"Ports"`
	} `json:"NetworkSettings"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
}

func (e engine) inspect(name string) (*ctrInfo, error) {
	b, err := e.out("inspect", "--type", "container", name)
	if err != nil {
		return nil, err
	}
	var list []ctrInfo
	if err := json.Unmarshal(b, &list); err != nil || len(list) == 0 {
		return nil, fmt.Errorf("container %s: onverwachte uitvoer van %s inspect", name, e.bin)
	}
	return &list[0], nil
}

func (ci *ctrInfo) image() string {
	if ci.ImageName != "" {
		return ci.ImageName
	}
	return ci.Config.Image
}

// findEngine zoekt welke podman/docker deze container kent. Als root ook rootless podman van gebruikers.
func findEngine(engName, runAs, container string) (engine, *ctrInfo, error) {
	var cands []engine
	names := []string{"podman", "docker"}
	if engName != "" {
		names = []string{engName}
	}
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			continue
		}
		if runAs != "" && n == "podman" && os.Geteuid() == 0 {
			u, err := user.Lookup(runAs)
			if err != nil {
				return engine{}, nil, fmt.Errorf("onbekende gebruiker %s", runAs)
			}
			cands = append(cands, engine{bin: n, user: runAs, uid: u.Uid})
			continue
		}
		cands = append(cands, engine{bin: n})
		if n == "podman" && os.Geteuid() == 0 && runAs == "" {
			ents, _ := os.ReadDir("/run/user")
			for _, en := range ents {
				if u, err := user.LookupId(en.Name()); err == nil && en.Name() != "0" {
					cands = append(cands, engine{bin: n, user: u.Username, uid: u.Uid})
				}
			}
		}
	}
	if len(cands) == 0 {
		return engine{}, nil, errors.New("podman of docker niet gevonden")
	}
	var firstErr error
	for _, e := range cands {
		ci, err := e.inspect(container)
		if err == nil {
			return e, ci, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return engine{}, nil, fmt.Errorf("container %q niet gevonden (geprobeerd: %s); geef --engine/--podman-user op: %v",
		container, engNames(cands), firstErr)
}

func engNames(es []engine) string {
	var s []string
	for _, e := range es {
		s = append(s, e.String())
	}
	return strings.Join(s, ", ")
}

// hostPort: op welke hostpoort is containerpoort p gepubliceerd (ook via network_mode container:X, bijv. een VPN-container).
func hostPort(e engine, ci *ctrInfo, p int) (string, string) {
	nm := ci.HostConfig.NetworkMode
	via := ""
	if strings.HasPrefix(nm, "container:") {
		other := strings.TrimPrefix(nm, "container:")
		if o, err := e.inspect(other); err == nil {
			ci = o
			via = strings.TrimPrefix(o.Name, "/")
		}
	}
	if nm == "host" {
		return strconv.Itoa(p), "host-netwerk"
	}
	for _, b := range ci.NetworkSettings.Ports[strconv.Itoa(p)+"/tcp"] {
		if b.HostPort != "" {
			return b.HostPort, via
		}
	}
	return "", via
}

func findFile(dir, name string, maxDepth int) string {
	best, bestDepth := "", 99
	base := strings.Count(filepath.Clean(dir), string(os.PathSeparator))
	_ = filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		depth := strings.Count(p, string(os.PathSeparator)) - base
		if de.IsDir() {
			if depth > maxDepth || (p != dir && (strings.HasPrefix(de.Name(), ".") || de.Name() == "rzpki" ||
				de.Name() == "Backups" || de.Name() == "backups" || de.Name() == "logs" || de.Name() == "cache")) {
				return filepath.SkipDir
			}
			return nil
		}
		if de.Name() == name && depth < bestDepth {
			best, bestDepth = p, depth
		}
		return nil
	})
	return best
}

// ------------------------------------------------------------------ commando
func cmdDeploy(args []string) error {
	if len(args) == 0 {
		deployUsage()
		return nil
	}
	switch args[0] {
	case "add":
		return deployAdd(args[1:])
	case "run":
		return deployRun(args[1:])
	case "list", "status":
		return deployList()
	case "remove", "rm":
		return deployRemove(args[1:])
	case "profiles":
		deployProfiles()
		return nil
	case "timer":
		return deployTimer(args[1:])
	}
	deployUsage()
	return errors.New("onbekend deploy-commando " + args[0])
}

func deployUsage() {
	fmt.Fprint(os.Stderr, `rzpki deploy - certificaten automatisch installeren en vernieuwen

  rzpki deploy add NAAM --profile sonarr --container sonarr --cn sonarr.thuis.lan [--san a,b]
                 [--template web] [--key ec256] [--days N] [--https-port N] [--verify host:poort]
                 [--dir CONFIGMAP] [--mount /config] [--engine podman|docker] [--podman-user USER]
                 [--config BESTAND] [--reload "COMMANDO"] [--no-run]
  rzpki deploy run [NAAM] [--force] [--quiet]   aanvragen/vernieuwen/installeren/controleren
  rzpki deploy list                             overzicht
  rzpki deploy remove NAAM                      niet meer beheren (bestanden en config blijven staan)
  rzpki deploy profiles                         ondersteunde apps
  rzpki deploy timer [--off]                    dagelijkse systemd-timer aan/uit
`)
}

func deployProfiles() {
	for _, n := range profileOrder {
		p := profiles[n]
		fmt.Printf("%-12s %s\n", n, p.Title)
		switch {
		case p.NoTLS != "":
			fmt.Printf("             %s\n", p.NoTLS)
		default:
			cfg := ""
			if p.Config != "" {
				cfg = ", past " + p.Config + " aan"
			}
			fmt.Printf("             %s%s\n             %s\n", strings.ToUpper(p.Format), cfg, p.Note)
		}
	}
}

func deployAdd(args []string) error {
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("deploy add", flag.ExitOnError)
	profileName := fs.String("profile", "", "profiel (zie: rzpki deploy profiles); leeg = raden uit de image")
	container := fs.String("container", "", "naam van de container")
	cn := fs.String("cn", "", "naam op het certificaat (bijv. sonarr.thuis.lan)")
	san := fs.String("san", "", "extra SAN's, komma-gescheiden (de CN komt er altijd in)")
	tpl := fs.String("template", "web", "template")
	key := fs.String("key", "", "sleuteltype (standaard die van het template; PFX-profielen: rsa2048 is het veiligst voor .NET)")
	days := fs.Int("days", 0, "geldigheid in dagen (standaard die van het template)")
	dir := fs.String("dir", "", "configmap op de host (standaard: de map die op --mount in de container zit)")
	mount := fs.String("mount", "/config", "pad van de configmap in de container")
	eng := fs.String("engine", "", "podman | docker (standaard: zoeken)")
	pu := fs.String("podman-user", "", "gebruiker van rootless podman (als je als root draait)")
	cfgFile := fs.String("config", "", "appconfig op de host (standaard: zoeken in de configmap)")
	port := fs.Int("https-port", 0, "HTTPS-poort in de container (standaard die van het profiel of uit de config)")
	verify := fs.String("verify", "", "host:poort om na installatie te controleren (standaard: CN + gepubliceerde poort)")
	reload := fs.String("reload", "", "commando na installatie in plaats van de container te herstarten")
	noRun := fs.Bool("no-run", false, "alleen opslaan, nog niets aanvragen of wijzigen")
	_ = fs.Parse(args)
	if fs.NArg() > 0 && name == "" {
		name = fs.Arg(0)
	}
	if *cn == "" {
		return errors.New("--cn is verplicht (de naam waarmee je de app opent, bijv. sonarr.thuis.lan)")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	d := &deployment{Container: *container, CN: strings.ToLower(*cn), Template: *tpl, Key: *key, Days: *days,
		Dir: *dir, Mount: strings.TrimRight(*mount, "/"), ConfigFile: *cfgFile, HTTPSPort: *port, Verify: *verify,
		Reload: *reload, Profile: *profileName}
	if d.Mount == "" {
		d.Mount = "/config"
	}
	dns, ips, emails, err := splitSANs(*san)
	if err != nil {
		return err
	}
	for _, x := range dns {
		d.SANs = append(d.SANs, x)
	}
	for _, x := range ips {
		d.SANs = append(d.SANs, x.String())
	}
	if len(emails) > 0 {
		return errors.New("e-mailadressen horen niet op een servercertificaat")
	}
	var e engine
	var ci *ctrInfo
	if d.Container != "" {
		e, ci, err = findEngine(*eng, *pu, d.Container)
		if err != nil {
			return err
		}
		d.Engine, d.RunAs = e.bin, e.user
		if d.Profile == "" {
			d.Profile = guessProfile(ci.image())
			if d.Profile == "" {
				return fmt.Errorf("kan het profiel niet raden uit image %s; geef --profile op (zie: rzpki deploy profiles)", ci.image())
			}
			fmt.Printf("Profiel %s (uit image %s)\n", d.Profile, ci.image())
		}
		if d.Dir == "" {
			for _, m := range ci.Mounts {
				if strings.TrimRight(m.Destination, "/") == d.Mount {
					d.Dir = m.Source
				}
			}
			if d.Dir == "" {
				return fmt.Errorf("container %s heeft geen map op %s; geef --dir en --mount op", d.Container, d.Mount)
			}
		}
	}
	p := profiles[d.Profile]
	if p == nil {
		return fmt.Errorf("onbekend profiel %q (zie: rzpki deploy profiles)", d.Profile)
	}
	if p.NoTLS != "" {
		return errors.New(p.NoTLS)
	}
	if d.Dir == "" {
		return errors.New("--dir is verplicht zonder --container")
	}
	if !dirExists(d.Dir) {
		return fmt.Errorf("map %s bestaat niet", d.Dir)
	}
	if d.Container == "" && d.app() && d.Mount == "/config" && *mount == "/config" {
		d.Mount = d.Dir // app draait direct op de host
	}
	if p.Config != "" && d.ConfigFile == "" {
		d.ConfigFile = findFile(d.Dir, p.Config, 4)
		if d.ConfigFile == "" {
			return fmt.Errorf("%s niet gevonden in %s; start de app eerst één keer of geef --config op", p.Config, d.Dir)
		}
	}
	if p.Format == "pfx" {
		if _, err := exec.LookPath("openssl"); err != nil {
			return errors.New("openssl is nodig om het PFX-bestand te maken (dnf/apt install openssl)")
		}
		d.PfxPass = randomPass()
	}
	if name == "" {
		name = d.Container
		if name == "" {
			name = d.Profile
		}
	}
	if !regexpName.MatchString(name) {
		return errors.New("ongeldige naam (letters, cijfers, . _ -)")
	}
	d.Name = name

	unlock, err := lockState()
	if err != nil {
		return err
	}
	defer unlock()
	st, err := loadState()
	if err != nil {
		return err
	}
	if old := st.find(name); old != nil {
		// zelfde naam: instellingen vervangen, uitgegeven certificaat en wachtwoord behouden
		d.RequestID, d.Serial, d.NotBefore, d.NotAfter, d.Pending = old.RequestID, old.Serial, old.NotBefore, old.NotAfter, old.Pending
		if old.PfxPass != "" && p.Format == "pfx" {
			d.PfxPass = old.PfxPass
		}
		*old = *d
		d = old
	} else {
		st.Deployments = append(st.Deployments, d)
	}

	// plan tonen
	fmt.Printf("Installatie %s\n  profiel:    %s (%s)\n  certificaat: %s", d.Name, p.Title, strings.ToUpper(p.Format), d.CN)
	if len(d.SANs) > 0 {
		fmt.Printf(" + %s", strings.Join(d.SANs, ", "))
	}
	fmt.Printf("\n  bestanden:  %s\n", d.outDir())
	if d.ConfigFile != "" {
		fmt.Printf("  config:     %s\n", d.ConfigFile)
	}
	if d.Container != "" {
		fmt.Printf("  container:  %s via %s\n", d.Container, e)
	}
	if p.Note != "" {
		fmt.Printf("  let op:     %s\n", p.Note)
	}
	if err := saveState(st); err != nil {
		return err
	}
	if *noRun {
		fmt.Println("Opgeslagen. Uitvoeren met: rzpki deploy run " + d.Name)
		return nil
	}
	c := newClient(cfg)
	res := runOne(c, cfg, d, true, false)
	_ = saveState(st)
	report(c, d)
	if res == 1 {
		return errors.New(d.LastMsg)
	}
	if res == 2 {
		return exitCode(2)
	}
	fmt.Println("Automatisch vernieuwen: rzpki deploy timer")
	return nil
}

// exitCode: stil afsluiten met deze code (fouten zijn al getoond).
type exitCode int

func (e exitCode) Error() string { return "exit " + strconv.Itoa(int(e)) }

var regexpName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func randomPass() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func deployRun(args []string) error {
	fs := flag.NewFlagSet("deploy run", flag.ExitOnError)
	force := fs.Bool("force", false, "nu een nieuw certificaat aanvragen, ook als het huidige nog goed is")
	quiet := fs.Bool("quiet", false, "alleen uitvoer bij wijzigingen of fouten (voor de timer)")
	var only string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		only, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	syncRoot(cfg)
	unlock, err := lockState()
	if err != nil {
		return err
	}
	defer unlock()
	st, err := loadState()
	if err != nil {
		return err
	}
	if only != "" && st.find(only) == nil {
		return fmt.Errorf("geen installatie %q (zie: rzpki deploy list)", only)
	}
	if len(st.Deployments) == 0 {
		if !*quiet {
			fmt.Println("Nog geen installaties. Begin met: rzpki deploy add ...")
		}
		return nil
	}
	c := newClient(cfg)
	worst := 0
	for _, d := range st.Deployments {
		if only != "" && d.Name != only {
			continue
		}
		r := runOne(c, cfg, d, !*quiet, *force)
		if r == 1 || (r == 2 && worst == 0) {
			worst = r
		}
		_ = saveState(st)
		report(c, d)
	}
	if worst != 0 {
		return exitCode(worst) // na de defer van de lock
	}
	return nil
}

func deployList() error {
	st, err := loadState()
	if err != nil {
		return err
	}
	if len(st.Deployments) == 0 {
		fmt.Println("Nog geen installaties.")
		return nil
	}
	fmt.Printf("%-14s %-11s %-26s %-10s %-11s %s\n", "NAAM", "PROFIEL", "CN", "STATUS", "VERLOOPT", "MELDING")
	for _, d := range st.Deployments {
		exp := "-"
		if d.NotAfter > 0 {
			exp = time.Unix(d.NotAfter, 0).Format("2006-01-02")
		}
		fmt.Printf("%-14s %-11s %-26s %-10s %-11s %s\n", d.Name, d.Profile, d.CN, d.LastStatus, exp, d.LastMsg)
	}
	return nil
}

func deployRemove(args []string) error {
	if len(args) == 0 {
		return errors.New("geef de naam op")
	}
	unlock, err := lockState()
	if err != nil {
		return err
	}
	defer unlock()
	st, err := loadState()
	if err != nil {
		return err
	}
	var keep []*deployment
	var gone *deployment
	for _, d := range st.Deployments {
		if d.Name == args[0] {
			gone = d
		} else {
			keep = append(keep, d)
		}
	}
	if gone == nil {
		return fmt.Errorf("geen installatie %q", args[0])
	}
	st.Deployments = keep
	if err := saveState(st); err != nil {
		return err
	}
	os.Remove(filepath.Join(pendingDir(), gone.Name+".key"))
	if cfg, err := loadConfig(); err == nil {
		gone.LastStatus = "removed"
		report(newClient(cfg), gone)
	}
	fmt.Printf("%s wordt niet meer beheerd. De bestanden in %s en de instellingen van de app zijn blijven staan.\n", gone.Name, gone.outDir())
	return nil
}

// ------------------------------------------------------------------ één installatie bijwerken
// Geeft 0 (ok), 2 (wacht op goedkeuring) of 1 (fout) terug; status staat in d.Last*.
func runOne(c *client, cfg *config, d *deployment, verbose, force bool) int {
	d.LastRun = time.Now().Unix()
	logf := func(f string, a ...any) {
		if verbose {
			fmt.Printf("["+d.Name+"] "+f+"\n", a...)
		}
	}
	fail := func(err error) int {
		d.LastStatus, d.LastMsg = "error", err.Error()
		fmt.Fprintf(os.Stderr, "[%s] FOUT: %v\n", d.Name, err)
		return 1
	}
	p := profiles[d.Profile]
	if p == nil {
		return fail(fmt.Errorf("onbekend profiel %s", d.Profile))
	}
	var e engine
	var ci *ctrInfo
	if d.Container != "" {
		var err error
		e, ci, err = findEngine(d.Engine, d.RunAs, d.Container)
		if err != nil {
			return fail(err)
		}
	}
	changed := false

	// 1. wachtende aanvraag ophalen
	var newKey []byte
	var issued *apiRequest
	if d.Pending > 0 {
		var r apiRequest
		if err := c.do("GET", fmt.Sprintf("/api/v1/requests/%d", d.Pending), nil, &r); err != nil {
			return fail(err)
		}
		switch r.Status {
		case "issued":
			kb, err := os.ReadFile(filepath.Join(pendingDir(), d.Name+".key"))
			if err != nil {
				d.Pending = 0
				return fail(errors.New("sleutel van de wachtende aanvraag is weg; draai opnieuw om een nieuwe aanvraag te doen"))
			}
			newKey, issued = kb, &r
			logf("aanvraag #%d is goedgekeurd", r.ID)
		case "pending":
			d.LastStatus, d.LastMsg = "pending", fmt.Sprintf("aanvraag #%d wacht op goedkeuring", r.ID)
			logf("%s", d.LastMsg)
			return 2
		default:
			d.Pending = 0
			os.Remove(filepath.Join(pendingDir(), d.Name+".key"))
			msg := ""
			if r.Error != nil {
				msg = ": " + *r.Error
			}
			return fail(fmt.Errorf("aanvraag #%d is %s%s", r.ID, r.Status, msg))
		}
	}

	// 2. nodig om (opnieuw) aan te vragen?
	if issued == nil {
		why := d.needsNew(force)
		if why != "" {
			logf("nieuw certificaat aanvragen: %s", why)
			r, key, err := d.request(c)
			if err != nil {
				return fail(err)
			}
			if r.Status == "pending" {
				if err := os.MkdirAll(pendingDir(), 0o700); err != nil {
					return fail(err)
				}
				if err := writeAtomic(filepath.Join(pendingDir(), d.Name+".key"), key, 0o600, -1, -1); err != nil {
					return fail(err)
				}
				d.Pending = r.ID
				d.LastStatus, d.LastMsg = "pending", fmt.Sprintf("aanvraag #%d wacht op goedkeuring; de volgende run installeert hem", r.ID)
				logf("%s", d.LastMsg)
				return 2
			}
			if r.Status != "issued" {
				return fail(fmt.Errorf("aanvraag #%d is %s", r.ID, r.Status))
			}
			newKey, issued = key, r
		}
	}

	// 3. bestanden schrijven
	if issued != nil {
		if err := d.install(cfg, issued, newKey); err != nil {
			return fail(err)
		}
		d.Pending = 0
		os.Remove(filepath.Join(pendingDir(), d.Name+".key"))
		changed = true
		logf("geïnstalleerd: serial %s, geldig tot %s", d.Serial, time.Unix(d.NotAfter, 0).Format("2006-01-02"))
	}

	// 4. appconfig
	f := d.files()
	var newCfg string
	cfgChanged := false
	if p.apply != nil {
		old, err := os.ReadFile(d.ConfigFile)
		if err != nil {
			return fail(fmt.Errorf("config lezen: %w", err))
		}
		out, port, err := p.apply(string(old), d, f)
		if err != nil {
			return fail(err)
		}
		if port > 0 {
			d.HTTPSPort = port
		}
		if out != string(old) {
			newCfg, cfgChanged = out, true
		}
	}

	// 5. toepassen: config wijzigen terwijl de app stopt, anders alleen herstarten
	switch {
	case cfgChanged && d.Container != "":
		logf("%s stoppen, %s aanpassen, starten", d.Container, filepath.Base(d.ConfigFile))
		if _, err := e.out("stop", "-t", "30", d.Container); err != nil {
			return fail(err)
		}
		werr := d.writeConfig(newCfg)
		if _, err := e.out("start", d.Container); err != nil {
			return fail(err)
		}
		if werr != nil {
			return fail(werr)
		}
	case cfgChanged:
		if err := d.writeConfig(newCfg); err != nil {
			return fail(err)
		}
		if err := d.reload(e, logf); err != nil {
			return fail(err)
		}
	case changed:
		if err := d.reload(e, logf); err != nil {
			return fail(err)
		}
	}

	// 6. controleren wat de app echt serveert
	target, note := d.verifyTarget(e, ci, p)
	d.Checked = target
	if target == "" {
		d.LastStatus, d.LastMsg = "warning", note
		logf("%s", note)
		return 0
	}
	wait := 2 * time.Second
	if changed || cfgChanged {
		wait = 90 * time.Second
	}
	res, err := verifyServed(target, d.CN, d.Serial, cfg.trustPEM(), wait)
	if err != nil && !(changed || cfgChanged) && d.Container != "" && d.Serial != "" && strings.Contains(err.Error(), "ander certificaat") {
		// draait nog met een oud certificaat (bijv. handmatig teruggezet): één keer herstarten
		logf("serveert een ander certificaat; herstarten")
		if _, rerr := e.out("restart", d.Container); rerr == nil {
			res, err = verifyServed(target, d.CN, d.Serial, cfg.trustPEM(), 90*time.Second)
		}
	}
	if err != nil {
		return fail(fmt.Errorf("controle %s: %v", target, err))
	}
	d.LastStatus, d.LastMsg = "ok", "serveert serial "+d.Serial+" op "+target+res
	if res != "" {
		d.LastStatus = "warning"
	}
	if changed || cfgChanged || verbose {
		fmt.Printf("[%s] OK: %s\n", d.Name, d.LastMsg)
	}
	return 0
}

func (d *deployment) outDir() string {
	if d.app() {
		return filepath.Join(d.Dir, "rzpki")
	}
	return d.Dir
}

// files: paden zoals de app ze ziet (in de container).
func (d *deployment) files() containerFiles {
	base := d.Mount
	if d.app() {
		base = strings.TrimRight(d.Mount, "/") + "/rzpki"
	}
	j := func(ext string) string { return base + "/" + d.Name + ext }
	return containerFiles{Key: j(".key"), Cert: j(".crt"), Chain: j(".chain.pem"), Full: j(".fullchain.pem"), PFX: j(".pfx")}
}

func (d *deployment) hostFile(ext string) string { return filepath.Join(d.outDir(), d.Name+ext) }

// needsNew: reden om een nieuw certificaat aan te vragen ("" = niet nodig).
func (d *deployment) needsNew(force bool) string {
	if force {
		return "--force"
	}
	cb, err := os.ReadFile(d.hostFile(".crt"))
	if err != nil {
		return "nog geen certificaat geïnstalleerd"
	}
	blk, _ := pem.Decode(cb)
	if blk == nil {
		return "certificaatbestand is onleesbaar"
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "certificaatbestand is onleesbaar"
	}
	kb, err := os.ReadFile(d.hostFile(".key"))
	if err != nil {
		return "sleutelbestand ontbreekt"
	}
	if !keyMatches(cert, kb) {
		return "sleutel hoort niet bij het certificaat"
	}
	if _, err := os.Stat(d.hostFile(".pfx")); err != nil && profiles[d.Profile].Format == "pfx" {
		return "PFX-bestand ontbreekt"
	}
	want := append([]string{d.CN}, d.SANs...)
	for _, n := range want {
		if err := cert.VerifyHostname(n); err != nil && !(net.ParseIP(n) == nil && containsFold(cert.DNSNames, n)) {
			return n + " staat niet op het huidige certificaat"
		}
	}
	life := cert.NotAfter.Sub(cert.NotBefore)
	renewAt := cert.NotBefore.Add(life * 2 / 3)
	if time.Now().After(renewAt) {
		return fmt.Sprintf("2/3 van de geldigheid is voorbij (verloopt %s)", cert.NotAfter.Format("2006-01-02"))
	}
	return ""
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func keyMatches(cert *x509.Certificate, keyPEM []byte) bool {
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return false
	}
	var k any
	var err error
	switch blk.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	default:
		return false
	}
	if err != nil {
		return false
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return false
	}
	pub, ok := s.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(cert.PublicKey)
}

// request maakt een nieuwe sleutel (alleen in het geheugen) en dient een aanvraag in.
func (d *deployment) request(c *client) (*apiRequest, []byte, error) {
	ts, err := templates(c)
	if err != nil {
		return nil, nil, err
	}
	var t *apiTemplate
	for i := range ts {
		if ts[i].Code == d.Template {
			t = &ts[i]
		}
	}
	if t == nil {
		return nil, nil, fmt.Errorf("template %q niet beschikbaar voor dit token", d.Template)
	}
	if t.KeySource == "portal" {
		return nil, nil, fmt.Errorf("bij template %q maakt het portal de sleutel; kies een template met een eigen CSR", d.Template)
	}
	kt := d.Key
	if kt == "" {
		kt = t.KeyDefault
	}
	var key crypto.Signer
	switch kt {
	case "ec256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048", "rsa3072", "rsa4096":
		bits, _ := strconv.Atoi(kt[3:])
		key, err = rsa.GenerateKey(rand.Reader, bits)
	default:
		err = fmt.Errorf("onbekend sleuteltype %s", kt)
	}
	if err != nil {
		return nil, nil, err
	}
	dns, ips, _, err := splitSANs(strings.Join(append([]string{d.CN}, d.SANs...), ","))
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: d.CN}, DNSNames: dns, IPAddresses: ips}, key)
	if err != nil {
		return nil, nil, err
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	host, _ := os.Hostname()
	note := fmt.Sprintf("rzpki deploy %s op %s (%s)", d.Name, host, profiles[d.Profile].Title)
	if d.RequestID > 0 {
		// dit formaat koppelt de aanvraag in het portal aan de vorige (tijdlijn / vernieuwingen)
		note = fmt.Sprintf("Vernieuwing van #%d (%s)", d.RequestID, note)
	}
	body := map[string]any{"template": d.Template, "note": note,
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
	if d.Days > 0 {
		body["days"] = d.Days
	}
	var r apiRequest
	if err := c.do("POST", "/api/v1/requests", body, &r); err != nil {
		return nil, nil, err
	}
	return &r, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

// install schrijft sleutel en certificaten (atomair, eigenaar = eigenaar van de configmap).
func (d *deployment) install(cfg *config, r *apiRequest, key []byte) error {
	cert := strings.TrimSpace(deref(r.Certificate)) + "\n"
	chain := strings.TrimSpace(deref(r.Chain)) + "\n"
	blk, _ := pem.Decode([]byte(cert))
	if blk == nil {
		return errors.New("portal gaf geen certificaat terug")
	}
	xc, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	if !keyMatches(xc, key) {
		return errors.New("uitgegeven certificaat hoort niet bij de sleutel")
	}
	uid, gid := -1, -1
	if fi, err := os.Stat(d.Dir); err == nil {
		uid, gid = fileOwner(fi)
	}
	out := d.outDir()
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	if uid >= 0 && os.Geteuid() == 0 {
		_ = os.Chown(out, uid, gid)
	} else if uid >= 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is van uid %d; draai rzpki deploy als root (sudo) zodat de app de bestanden kan lezen", d.Dir, uid)
	}
	// sleutel eerst, zodat er nooit een certificaat naast een verkeerde sleutel staat
	if err := writeAtomic(d.hostFile(".key"), key, 0o600, uid, gid); err != nil {
		return err
	}
	files := []struct {
		ext, body string
	}{{".crt", cert}, {".chain.pem", chain}, {".fullchain.pem", cert + chain}}
	for _, f := range files {
		if err := writeAtomic(d.hostFile(f.ext), []byte(f.body), 0o644, uid, gid); err != nil {
			return err
		}
	}
	if profiles[d.Profile].Format == "pfx" {
		tmp := d.hostFile(".pfx.tmp")
		cmd := exec.Command("openssl", "pkcs12", "-export", "-inkey", d.hostFile(".key"), "-in", d.hostFile(".crt"),
			"-certfile", d.hostFile(".chain.pem"), "-name", d.CN, "-passout", "env:RZPKI_PFX_PASS", "-out", tmp)
		cmd.Env = append(os.Environ(), "RZPKI_PFX_PASS="+d.PfxPass)
		if b, err := cmd.CombinedOutput(); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("PFX maken mislukt: %s", strings.TrimSpace(string(b)))
		}
		_ = os.Chmod(tmp, 0o600)
		if uid >= 0 && os.Geteuid() == 0 {
			_ = os.Chown(tmp, uid, gid)
		}
		if err := os.Rename(tmp, d.hostFile(".pfx")); err != nil {
			return err
		}
	}
	d.RequestID, d.Serial = r.ID, fmt.Sprintf("%x", xc.SerialNumber)
	d.NotBefore, d.NotAfter = xc.NotBefore.Unix(), xc.NotAfter.Unix()
	return nil
}

// writeConfig bewaart eenmalig een kopie van het origineel en schrijft de nieuwe config met dezelfde eigenaar en rechten.
func (d *deployment) writeConfig(content string) error {
	fi, err := os.Stat(d.ConfigFile)
	if err != nil {
		return err
	}
	bak := d.ConfigFile + ".rzpki-backup"
	if _, err := os.Stat(bak); errors.Is(err, fs.ErrNotExist) {
		if b, err := os.ReadFile(d.ConfigFile); err == nil {
			_ = os.WriteFile(bak, b, fi.Mode().Perm()&0o600|0o600)
		}
	}
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid, gid = fileOwner(fi)
		_ = os.Chown(bak, uid, gid)
	}
	return writeAtomic(d.ConfigFile, []byte(content), fi.Mode().Perm(), uid, gid)
}

func (d *deployment) reload(e engine, logf func(string, ...any)) error {
	if d.Reload != "" {
		logf("%s", d.Reload)
		b, err := exec.Command("sh", "-c", d.Reload).CombinedOutput()
		if err != nil {
			return fmt.Errorf("reload-commando mislukt: %s", strings.TrimSpace(string(b)))
		}
		return nil
	}
	if d.Container != "" {
		logf("%s herstarten", d.Container)
		_, err := e.out("restart", "-t", "30", d.Container)
		return err
	}
	logf("herstart de dienst zelf om het nieuwe certificaat te laden (of geef --reload op)")
	return nil
}

// verifyTarget: host:poort om te controleren, of "" plus uitleg.
func (d *deployment) verifyTarget(e engine, ci *ctrInfo, p *profile) (string, string) {
	if d.Verify != "" {
		if _, _, err := net.SplitHostPort(d.Verify); err != nil {
			return d.Verify + ":443", ""
		}
		return d.Verify, ""
	}
	if ci == nil || d.HTTPSPort == 0 {
		return "", "geïnstalleerd; niet gecontroleerd (geef --verify host:poort op om te controleren wat de app serveert)"
	}
	hp, via := hostPort(e, ci, d.HTTPSPort)
	if hp == "" {
		in := d.Container
		if via != "" {
			in = via + " (de netwerkcontainer van " + d.Container + ")"
		}
		return "", fmt.Sprintf("geïnstalleerd, maar poort %d is niet gepubliceerd: voeg -p %d:%d toe aan %s (of geef --verify host:poort op)",
			d.HTTPSPort, d.HTTPSPort, d.HTTPSPort, in)
	}
	return net.JoinHostPort("127.0.0.1", hp), ""
}

// verifyServed maakt een TLS-verbinding (SNI = CN) en kijkt of het nieuwe certificaat wordt geserveerd,
// met de intermediate erbij. Probeert het tot wait verstreken is (apps hebben even nodig om te starten).
func verifyServed(target, sni, serial, rootPEM string, wait time.Duration) (string, error) {
	end := time.Now().Add(wait)
	var last error
	for {
		warn, err := verifyOnce(target, sni, serial, rootPEM)
		if err == nil {
			return warn, nil
		}
		last = err
		if time.Now().After(end) {
			return "", last
		}
		time.Sleep(3 * time.Second)
	}
}

func verifyOnce(target, sni, serial, rootPEM string) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", target,
		&tls.Config{ServerName: sni, InsecureSkipVerify: true}) // zelf controleren hieronder
	if err != nil {
		return "", fmt.Errorf("geen TLS: %v", err)
	}
	defer conn.Close()
	pcs := conn.ConnectionState().PeerCertificates
	if len(pcs) == 0 {
		return "", errors.New("geen certificaat ontvangen")
	}
	got := fmt.Sprintf("%x", pcs[0].SerialNumber)
	if serial != "" && got != serial {
		return "", fmt.Errorf("serveert een ander certificaat (%s, serial %s)", pcs[0].Subject.String(), got)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(rootPEM))
	inter := x509.NewCertPool()
	for _, c := range pcs[1:] {
		inter.AddCert(c)
	}
	if _, err := pcs[0].Verify(x509.VerifyOptions{DNSName: sni, Roots: roots, Intermediates: inter}); err != nil {
		if len(pcs) == 1 {
			return " (let op: de app stuurt de intermediate niet mee; clients die die niet kennen geven een fout)", nil
		}
		return "", fmt.Errorf("certificaat niet geldig: %v", err)
	}
	return "", nil
}

// report stuurt de status naar het portal (pagina Installaties). Fouten zijn niet fataal.
func report(c *client, d *deployment) {
	host, _ := os.Hostname()
	body := map[string]any{"name": d.Name, "host": host, "profile": d.Profile, "container": d.Container,
		"cn": d.CN, "sans": d.SANs, "request_id": d.RequestID, "pending": d.Pending, "serial": d.Serial,
		"not_after": d.NotAfter, "status": d.LastStatus, "message": d.LastMsg, "verify": d.Checked,
		"https_port": d.HTTPSPort, "version": version}
	if err := c.do("POST", "/api/v1/deployments", body, nil); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] status niet naar het portal gestuurd: %v\n", d.Name, err)
	}
}

// ------------------------------------------------------------------ timer
func deployTimer(args []string) error {
	fs := flag.NewFlagSet("deploy timer", flag.ExitOnError)
	off := fs.Bool("off", false, "timer uitzetten")
	_ = fs.Parse(args)
	if runtime.GOOS == "windows" {
		return errors.New("op Windows: maak een geplande taak met 'rzpki deploy run --quiet'")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	root := os.Geteuid() == 0
	dir := "/etc/systemd/system"
	sc := []string{}
	if !root {
		h, _ := os.UserConfigDir()
		dir = filepath.Join(h, "systemd", "user")
		sc = []string{"--user"}
	}
	svc, tmr := filepath.Join(dir, "rzpki-deploy.service"), filepath.Join(dir, "rzpki-deploy.timer")
	if *off {
		_ = run("systemctl", append(sc, "disable", "--now", "rzpki-deploy.timer")...)
		os.Remove(svc)
		os.Remove(tmr)
		_ = run("systemctl", append(sc, "daemon-reload")...)
		fmt.Println("Timer uitgezet.")
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	unit := fmt.Sprintf("[Unit]\nDescription=Rz//PKI: certificaten installeren en vernieuwen\nWants=network-online.target\nAfter=network-online.target\n\n"+
		"[Service]\nType=oneshot\nExecStart=%s deploy run --quiet\nSuccessExitStatus=2\n", exe)
	timer := "[Unit]\nDescription=Rz//PKI deploy dagelijks\n\n[Timer]\nOnCalendar=*-*-* 03:30:00\nOnBootSec=10min\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
	if err := os.WriteFile(svc, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(tmr, []byte(timer), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", append(sc, "daemon-reload")...); err != nil {
		return err
	}
	if err := run("systemctl", append(sc, "enable", "--now", "rzpki-deploy.timer")...); err != nil {
		return err
	}
	fmt.Printf("Timer actief: elke nacht tussen 03:30 en 04:30 (en 10 min na het opstarten).\nLog: journalctl %s-u rzpki-deploy\n",
		map[bool]string{true: "", false: "--user "}[root])
	if !root {
		u, _ := user.Current()
		fmt.Printf("Tip: 'loginctl enable-linger %s' zodat de timer ook draait als je niet bent ingelogd.\n", u.Username)
	}
	return nil
}

// ------------------------------------------------------------------ helpers
func writeAtomic(path string, data []byte, mode os.FileMode, uid, gid int) error {
	tmp := path + ".rzpki-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	if uid >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(tmp, uid, gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, path)
}
