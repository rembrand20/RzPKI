package main

// Koppeling met rzpki-ops: de root-helper op de host die updates installeert, backups maakt en
// naar de doellocatie (map, SMB, NFS, SFTP) kopieert. De agent (gebruiker rzpki) mag alleen een
// opdracht klaarzetten uit een vaste lijst; rzpki-ops controleert die zelf opnieuw.
//
//   ~/.local/share/rzpki/ops/request.json   opdracht (wordt door een systemd path-unit opgepakt)
//   ~/.config/rzpki/ops.json                planning en doellocatie (gelezen door rzpki-ops)
//   /var/lib/rzpki-ops/                     status, versie-info en logs (geschreven door root)

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	opsDir      = filepath.Join(home, ".local/share/rzpki/ops")
	opsStateDir = env("RZPKI_OPS_STATE", "/var/lib/rzpki-ops")

	tagRe      = regexp.MustCompile(`^v\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`) // updatekanaal main: een commit op origin/main
	timeRe     = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	absPathRe  = regexp.MustCompile(`^/[A-Za-z0-9._/ -]{1,200}$`)
	shareRe    = regexp.MustCompile(`^[A-Za-z0-9._ $-]{1,80}(/[A-Za-z0-9._ -]{1,80})*$`)
	userRe     = regexp.MustCompile(`^[A-Za-z0-9._@\\-]{1,64}$`)
	remoteRe   = regexp.MustCompile(`^[A-Za-z0-9._/~-]{0,200}$`)
	tzRe       = regexp.MustCompile(`^[A-Za-z]+(/[A-Za-z0-9_+-]+){0,2}$`)
	forbidDirs = []string{"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var", "/opt", "/home", "/tmp"}
)

func bufioReader(f *os.File) io.Reader { return bufio.NewReaderSize(f, 1<<20) }

// ------------------------------------------------------------------ opdrachten
type opsReq struct {
	Op    string `json:"op"`
	Tag   string `json:"tag,omitempty"`
	Type  string `json:"type,omitempty"`
	Label string `json:"label,omitempty"`
	Name  string `json:"name,omitempty"`
	By    string `json:"by,omitempty"`
}

func opsRequest(q opsReq) (any, error) {
	if _, err := os.Stat(opsStateDir); err != nil {
		return nil, fail("de update- en backuphelper (rzpki-ops) is niet geïnstalleerd; draai install.sh --update op de server")
	}
	switch q.Op {
	case "check", "list-remote", "test-target":
	case "update":
		if !tagRe.MatchString(q.Tag) && !commitRe.MatchString(q.Tag) {
			return nil, fail("ongeldige versie")
		}
	case "backup":
		if q.Type != "full" && q.Type != "db" {
			return nil, fail("ongeldig backuptype")
		}
		if !bkLabelRe.MatchString(q.Label) {
			return nil, fail("ongeldig label")
		}
	case "fetch":
		if !bkNameRe.MatchString(q.Name) {
			return nil, fail("ongeldige bestandsnaam")
		}
	default:
		return nil, fail("onbekende opdracht")
	}
	if !regexp.MustCompile(`^[a-z0-9._-]{0,32}$`).MatchString(q.By) {
		q.By = ""
	}
	if err := os.MkdirAll(opsDir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(opsDir, "request.json")
	if _, err := os.Stat(p); err == nil {
		return nil, fail("er staat al een opdracht klaar; wacht een paar seconden")
	}
	if st := opsStatusFile(); st["state"] == "running" {
		return nil, fail("er loopt al een opdracht (%v)", st["op"])
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	id := time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b)
	m := map[string]any{"id": id, "op": q.Op, "tag": q.Tag, "type": q.Type, "label": q.Label, "name": q.Name, "by": q.By, "at": time.Now().Unix()}
	j, _ := json.Marshal(m)
	if err := writeFile(p, string(j), 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"id": id}, nil
}

func readJSONFile(p string) map[string]any {
	m := map[string]any{}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func opsStatusFile() map[string]any { return readJSONFile(filepath.Join(opsStateDir, "status.json")) }

var logIDRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$|^auto-[a-z]+-[0-9]{8}-[0-9]{4}$`)

func opsStatus(logID string, lines int) (any, error) {
	_, err := os.Stat(opsStateDir)
	res := map[string]any{
		"installed": err == nil,
		"status":    opsStatusFile(),
		"version":   readJSONFile(filepath.Join(opsStateDir, "version.json")),
		"remote":    readJSONFile(filepath.Join(opsStateDir, "remote.json")),
		"history":   readHistory(),
		"pending":   fileExists(filepath.Join(opsDir, "request.json")),
		"agent":     version,
	}
	if logID == "" {
		if id, ok := res["status"].(map[string]any)["id"].(string); ok {
			logID = id
		}
	}
	if logID != "" && logIDRe.MatchString(logID) {
		res["log"] = tailFile(filepath.Join(opsStateDir, "log", logID+".log"), lines)
		res["log_id"] = logID
	}
	if lr := readJSONFile(filepath.Join(stateDir, "last-restore.json")); len(lr) > 0 {
		res["last_restore"] = lr
	}
	return res, nil
}

func readHistory() []any {
	var out []any
	f, err := os.Open(filepath.Join(opsStateDir, "history.jsonl"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil {
			out = append(out, m)
		}
	}
	if len(out) > 50 {
		out = out[len(out)-50:]
	}
	// nieuwste eerst
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func tailFile(p string, lines int) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	if lines <= 0 {
		lines = 80
	}
	l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(l) > lines {
		l = l[len(l)-lines:]
	}
	return strings.Join(l, "\n")
}

// ------------------------------------------------------------------ planning en doellocatie
type opsConfig struct {
	TZ     string `json:"tz"`
	Update struct {
		Auto    bool   `json:"auto"`
		Time    string `json:"time"`
		Channel string `json:"channel"` // releases | main
	} `json:"update"`
	Backup struct {
		Auto      bool   `json:"auto"`
		Time      string `json:"time"`
		Freq      string `json:"freq"`    // daily | weekly
		Weekday   int    `json:"weekday"` // 1 = maandag … 7 = zondag
		Type      string `json:"type"`
		Keep      int    `json:"keep"`       // op de doellocatie
		KeepLocal int    `json:"keep_local"` // op de server
	} `json:"backup"`
	Target opsTarget `json:"target"`
}

type opsTarget struct {
	Type      string `json:"type"` // none | dir | smb | nfs | sftp
	Path      string `json:"path,omitempty"`
	Host      string `json:"host,omitempty"`
	Share     string `json:"share,omitempty"`
	Port      int    `json:"port,omitempty"`
	User      string `json:"user,omitempty"`
	Pass      string `json:"pass,omitempty"`
	Domain    string `json:"domain,omitempty"`
	RemoteDir string `json:"remote_dir,omitempty"`
}

func opsConfigure(c opsConfig) (any, error) {
	if c.TZ == "" {
		c.TZ = "Europe/Amsterdam"
	}
	if !tzRe.MatchString(c.TZ) {
		return nil, fail("ongeldige tijdzone")
	}
	if !timeRe.MatchString(c.Update.Time) || !timeRe.MatchString(c.Backup.Time) {
		return nil, fail("tijd moet UU:MM zijn")
	}
	if c.Update.Channel == "" {
		c.Update.Channel = "releases"
	}
	if c.Update.Channel != "releases" && c.Update.Channel != "main" {
		return nil, fail("ongeldig updatekanaal")
	}
	if c.Backup.Freq != "daily" && c.Backup.Freq != "weekly" {
		return nil, fail("ongeldige frequentie")
	}
	if c.Backup.Weekday < 1 || c.Backup.Weekday > 7 {
		return nil, fail("ongeldige weekdag")
	}
	if c.Backup.Type != "full" && c.Backup.Type != "db" {
		return nil, fail("ongeldig backuptype")
	}
	if c.Backup.Keep < 1 || c.Backup.Keep > 365 || c.Backup.KeepLocal < 1 || c.Backup.KeepLocal > 100 {
		return nil, fail("bewaren: 1 tot 365 op de doellocatie, 1 tot 100 op de server")
	}
	t := &c.Target
	switch t.Type {
	case "none":
		*t = opsTarget{Type: "none"}
	case "dir":
		p := filepath.Clean(t.Path)
		if !absPathRe.MatchString(t.Path) || strings.Contains(t.Path, "..") || contains(forbidDirs, p) {
			return nil, fail("geef een eigen map op, bijv. /mnt/backup/rzpki (geen systeemmap)")
		}
		t.Path = p
	case "smb", "nfs", "sftp":
		if !hostRe.MatchString(t.Host) {
			return nil, fail("ongeldige server (hostnaam of IP-adres)")
		}
		if t.Type == "smb" && !shareRe.MatchString(t.Share) {
			return nil, fail("geef de share op, bijv. backup of backup/rzpki")
		}
		if t.Type == "nfs" && (!absPathRe.MatchString(t.Share) || strings.Contains(t.Share, "..")) {
			return nil, fail("geef het NFS-pad op, bijv. /mnt/tank/backup")
		}
		if t.Type != "nfs" && !userRe.MatchString(t.User) {
			return nil, fail("geef een gebruikersnaam op")
		}
		if t.Domain != "" && !regexp.MustCompile(`^[A-Za-z0-9.-]{1,64}$`).MatchString(t.Domain) {
			return nil, fail("ongeldig domein")
		}
		if !remoteRe.MatchString(t.RemoteDir) || strings.Contains(t.RemoteDir, "..") {
			return nil, fail("ongeldige map op de server")
		}
		if strings.ContainsAny(t.Pass, "\n\r\x00") || len(t.Pass) > 256 {
			return nil, fail("ongeldig wachtwoord")
		}
		if t.Port < 0 || t.Port > 65535 {
			return nil, fail("ongeldige poort")
		}
	default:
		return nil, fail("onbekende doellocatie")
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := writeFile(filepath.Join(cfgDir, "ops.json"), string(b)+"\n", 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

// sftpKey maakt (eenmalig) het SSH-sleutelpaar waarmee rzpki-ops naar de SFTP-server kopieert.
func sftpKey(renew bool) (any, error) {
	k := filepath.Join(cfgDir, "backup_ed25519")
	if renew {
		_ = os.Remove(k)
		_ = os.Remove(k + ".pub")
	}
	if !fileExists(k) {
		host, _ := os.Hostname()
		cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rzpki-backup@"+host, "-f", k)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fail("ssh-keygen mislukt: %s", strings.TrimSpace(string(out)))
		}
	}
	pub, err := os.ReadFile(k + ".pub")
	if err != nil {
		return nil, err
	}
	kh, _ := os.ReadFile(filepath.Join(cfgDir, "backup_known_hosts"))
	return map[string]any{"pub": strings.TrimSpace(string(pub)), "known_hosts": strings.TrimSpace(string(kh))}, nil
}
