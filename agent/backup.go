package main

// Backup en herstel. Een backup is "full" (databases, volumes, config: alles om op een nieuwe VM
// terug te zetten) of "db" (alleen de portal- en step-ca-database). Een volledige backup kan ook
// gebruikt worden om alleen de databases terug te zetten.
//
// Maken kan zonder geheim (publieke sleutel backup.pub); terugzetten vraagt de herstelcode.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	version   = "dev" // gezet bij het bouwen (-X main.version=…)
	cfgDir    = filepath.Join(home, ".config/rzpki")
	backupDir = env("RZPKI_BACKUP_DIR", filepath.Join(home, ".local/share/rzpki/backups"))

	bkNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.rzbak$`)
	bkLabelRe = regexp.MustCompile(`^[a-z0-9-]{0,24}$`)
	bkDBs     = []string{"rzpki_portal", "stepca"}
	bkVolumes = []string{"rzpki-ca", "rzpki-portal", "rzpki-root"}
	bkCfg     = map[string]bool{"portal.env": true, "agent.env": true, "backup.pub": true, "ops.json": true}
	bkQuadlet = map[string]bool{"rzpki-ca.container": true, "rzpki-root.container": true}
	// step-ca-tabellen die bij "alleen databases terugzetten" worden samengevoegd:
	// intrekkingen en uitgegeven certificaten gaan zo nooit verloren.
	bkMerge = []string{"x509_certs", "x509_certs_data", "revoked_x509_certs", "used_ott"}
)

// ------------------------------------------------------------------ sleutel
func loadBackupPub() (*bkPub, error) {
	b, err := os.ReadFile(filepath.Join(cfgDir, "backup.pub"))
	if err != nil {
		return nil, fail("er is nog geen herstelsleutel ingesteld (Beheer → Backup)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fail("backup.pub is beschadigd")
	}
	return bkParsePub(raw)
}

func backupKeyInfo() (any, error) {
	res := map[string]any{"fp": "", "pending_fp": "", "dir": backupDir}
	if p, err := loadBackupPub(); err == nil {
		res["fp"] = bkFingerprint(p.raw)
	}
	if b, err := os.ReadFile(filepath.Join(stateDir, "backup.pub.pending")); err == nil {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b))); err == nil {
			res["pending_fp"] = bkFingerprint(raw)
		}
	}
	return res, nil
}

// backupNewKey maakt een nieuwe herstelcode. De publieke sleutel wordt pas actief na bevestiging.
func backupNewKey() (any, error) {
	code, sec := newBackupCode()
	k, err := bkKeys(sec)
	wipe(sec)
	if err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(stateDir, "backup.pub.pending"), base64.StdEncoding.EncodeToString(k.pub.raw)+"\n", 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"code": code, "fp": bkFingerprint(k.pub.raw)}, nil
}

func backupConfirmKey(code string) (any, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, "backup.pub.pending"))
	if err != nil {
		return nil, fail("er is geen nieuwe herstelcode om te bevestigen")
	}
	sec, err := parseBackupCode(code)
	if err != nil {
		return nil, err
	}
	k, err := bkKeys(sec)
	wipe(sec)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(k.pub.raw) != strings.TrimSpace(string(b)) {
		return nil, fail("deze code hoort niet bij de nieuwe herstelsleutel; controleer wat je hebt opgeschreven")
	}
	if err := writeFile(filepath.Join(cfgDir, "backup.pub"), strings.TrimSpace(string(b))+"\n", 0o600); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(stateDir, "backup.pub.pending"))
	return map[string]any{"fp": bkFingerprint(k.pub.raw)}, nil
}

func privFromCode(code string) (*bkPriv, error) {
	sec, err := parseBackupCode(code)
	if err != nil {
		return nil, err
	}
	defer wipe(sec)
	return bkKeys(sec)
}

// ------------------------------------------------------------------ vergrendeling (agent én CLI)
func backupLock() (func(), error) {
	_ = os.MkdirAll(stateDir, 0o700)
	f, err := os.OpenFile(filepath.Join(stateDir, "backup.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fail("er loopt al een backup of herstel; wacht tot die klaar is")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// ------------------------------------------------------------------ maken
func listFiles(dir string, ok func(string) bool) []string {
	var out []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Type().IsRegular() && ok(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

var stateFileRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// extra intermediates (zie cas.go): eigen database, volume en quadlet
var (
	bkExtraDB  = regexp.MustCompile(`^stepca_[a-z][a-z0-9]{1,15}$`)
	bkExtraVol = regexp.MustCompile(`^rzpki-ca-[a-z][a-z0-9]{1,15}$`)
)

func bkDBOk(n string) bool  { return contains(bkDBs, n) || bkExtraDB.MatchString(n) }
func bkVolOk(n string) bool { return contains(bkVolumes, n) || bkExtraVol.MatchString(n) }
func bkQuadletOk(n string) bool {
	return bkQuadlet[n] || bkExtraVol.MatchString(strings.TrimSuffix(n, ".container")) && strings.HasSuffix(n, ".container")
}

// caDBs: databases van alle CA's (standaard + extra).
func caDBs() []string {
	var d []string
	for _, s := range allCAs() {
		d = append(d, caDB(s))
	}
	return d
}

func backupEntries(typ string) []string {
	var e []string
	for _, db := range bkDBs {
		e = append(e, "db/"+db+".sql")
	}
	for _, s := range allCAs()[1:] {
		e = append(e, "db/"+caDB(s)+".sql")
	}
	if typ != "full" {
		return e
	}
	vols := append([]string{}, bkVolumes...)
	for _, s := range allCAs()[1:] {
		vols = append(vols, caName(s))
	}
	for _, v := range vols {
		if volumeExists(v) {
			e = append(e, "vol/"+v+".tar")
		}
	}
	for _, f := range listFiles(cfgDir, func(n string) bool { return bkCfg[n] }) {
		e = append(e, "cfg/"+f)
	}
	for _, f := range listFiles(quadletDir, bkQuadletOk) {
		e = append(e, "quadlet/"+f)
	}
	for _, f := range listFiles(stateDir, func(n string) bool {
		return stateFileRe.MatchString(n) && !strings.HasSuffix(n, ".lock") && !strings.HasPrefix(n, "backup.pub")
	}) {
		e = append(e, "state/"+f)
	}
	return e
}

func copyFileTo(path string, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func backupCreate(out io.Writer, pub *bkPub, typ, label string) (bkHeader, error) {
	if typ != "full" && typ != "db" {
		return bkHeader{}, fail("onbekend backuptype %q", typ)
	}
	host, _ := os.Hostname()
	h := bkHeader{Type: typ, Created: time.Now().Unix(), Label: label, Version: version, Host: host, Entries: backupEntries(typ)}
	bw, err := newBkWriter(out, pub, h)
	if err != nil {
		return h, err
	}
	for _, name := range h.Entries {
		kind, n, _ := strings.Cut(name, "/")
		err := bw.entry(name, func(w io.Writer) error {
			switch kind {
			case "db":
				return dbDump(strings.TrimSuffix(n, ".sql"), w)
			case "vol":
				return volumeExport(strings.TrimSuffix(n, ".tar"), w)
			case "cfg":
				return copyFileTo(filepath.Join(cfgDir, n), w)
			case "quadlet":
				return copyFileTo(filepath.Join(quadletDir, n), w)
			case "state":
				return copyFileTo(filepath.Join(stateDir, n), w)
			}
			return fail("onbekend item %s", name)
		})
		if err != nil {
			return h, fail("backup van %s mislukt: %v", name, err)
		}
	}
	h.FP = bkFingerprint(pub.raw)
	return h, bw.close()
}

// backupToDir maakt een backup in backupDir en geeft de bestandsnaam.
func backupToDir(pub *bkPub, typ, label string) (string, error) {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	name := "rzpki-" + typ + "-" + time.Now().Format("20060102-150405")
	if label != "" {
		name += "-" + label
	}
	name += ".rzbak"
	tmp := filepath.Join(backupDir, "."+name+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, err = backupCreate(f, pub, typ, label)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return name, os.Rename(tmp, filepath.Join(backupDir, name))
}

// ------------------------------------------------------------------ terugzetten
type restoreOpts struct {
	Type   string // full | db
	Keep   bool   // intrekkingen en certificaten van na de backup behouden
	Safety bool   // eerst een vangnet-backup van de huidige toestand
	JobID  string // voor de onderhoudspagina van het portal
}

var restoreSteps = []string{"Backup en herstelcode controleren", "Vangnet-backup van de huidige toestand",
	"Diensten stoppen", "Gegevens terugzetten", "Diensten starten"}

func maintenance(on bool, info map[string]any) {
	p := filepath.Join(filepath.Dir(socketPath), "maintenance")
	if !on {
		_ = os.Remove(p)
		return
	}
	info["since"] = time.Now().Unix()
	b, _ := json.Marshal(info)
	_ = writeFile(p, string(b), 0o644)
}

func countRows(db, table string) int {
	out, err := dbQuery("SELECT COUNT(*) FROM `" + db + "`.`" + table + "`")
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	return n
}

func existingMergeTables(db string) []string {
	if !bkDBOk(db) {
		return nil
	}
	out, err := dbQuery("SELECT table_name FROM information_schema.tables WHERE table_schema = '" + db + "'")
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	for _, l := range strings.Fields(out) {
		have[l] = true
	}
	var t []string
	for _, n := range bkMerge {
		if have[n] {
			t = append(t, n)
		}
	}
	return t
}

var envPwRe = regexp.MustCompile(`^[A-Za-z0-9]{8,128}$`)

func envValue(content, key string) string {
	for _, l := range strings.Split(content, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// backupRestore zet een backup terug. step wordt aangeroepen bij elke stap (index in restoreSteps).
func backupRestore(path string, priv *bkPriv, o restoreOpts, step func(int)) (string, error) {
	unlock, err := backupLock()
	if err != nil {
		return "", err
	}
	defer unlock()
	open := func() (*bkReader, *os.File, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, fail("backup niet gevonden")
		}
		r, err := openBk(bufioReader(f), priv)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		return r, f, nil
	}
	// 1. alles controleren vóór er iets verandert
	step(0)
	r, f, err := open()
	if err != nil {
		return "", err
	}
	h := r.H
	if o.Type == "full" && h.Type != "full" {
		f.Close()
		return "", fail("dit is een database-backup; die kan alleen de databases terugzetten")
	}
	sizes, err := r.verifyAll()
	f.Close()
	if err != nil {
		return "", err
	}
	for _, db := range bkDBs {
		if _, ok := sizes["db/"+db+".sql"]; !ok {
			return "", fail("backup mist de database %s", db)
		}
	}
	maintenance(true, map[string]any{"kind": "restore", "title": "Backup terugzetten", "job": o.JobID})
	defer maintenance(false, nil)

	// 2. vangnet
	step(1)
	safety := ""
	if o.Safety {
		if pub, err := loadBackupPub(); err == nil {
			if safety, err = backupToDir(pub, "full", "voor-herstel"); err != nil {
				return "", fail("vangnet-backup mislukt, er is niets veranderd: %v", err)
			}
		}
	}
	var merge bytes.Buffer
	if o.Keep {
		for _, db := range caDBs() {
			if _, ok := sizes["db/"+db+".sql"]; !ok {
				continue // deze CA zit niet in de backup; zijn database blijft gewoon staan
			}
			if tables := existingMergeTables(db); len(tables) > 0 {
				merge.WriteString("USE `" + db + "`;\n")
				if err := dbDumpRows(db, tables, &merge); err != nil {
					return "", fail("huidige intrekkingen bewaren mislukt, er is niets veranderd: %v", err)
				}
			}
		}
	}

	// 3. stoppen
	step(2)
	full := o.Type == "full"
	caWas := map[string]string{}
	for _, c := range allCAs() {
		caWas[c] = containerState(caName(c))
		_ = unitCtl("stop", caUnit(c))
	}
	if full {
		if rootRunning() {
			_ = stopRootContainer()
		}
		_ = unitCtl("stop", "rzpki-root.service")
		_ = unitCtl("stop", "rzpki-portal.service")
	}

	// 4. terugzetten
	step(3)
	r, f, err = open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	envs := map[string]string{}
	for {
		name, er, err := r.next()
		if err != nil {
			return "", fail("terugzetten afgebroken: %v", err)
		}
		if name == "" {
			break
		}
		kind, n, _ := strings.Cut(name, "/")
		if kind != "db" && !full {
			continue
		}
		switch {
		case kind == "db" && bkDBOk(strings.TrimSuffix(n, ".sql")):
			err = dbLoad(er)
		case kind == "vol" && bkVolOk(strings.TrimSuffix(n, ".tar")):
			err = volumeReplace(strings.TrimSuffix(n, ".tar"), er)
		case kind == "cfg" && bkCfg[n]:
			var b []byte
			if b, err = io.ReadAll(io.LimitReader(er, 1<<20)); err == nil {
				envs[n] = string(b)
				err = writeFile(filepath.Join(cfgDir, n), string(b), 0o600)
			}
		case kind == "quadlet" && bkQuadletOk(n):
			var b []byte
			if b, err = io.ReadAll(io.LimitReader(er, 1<<20)); err == nil {
				err = writeFile(filepath.Join(quadletDir, n), string(b), 0o644)
			}
		case kind == "state" && stateFileRe.MatchString(n) && !strings.HasPrefix(n, "backup."):
			var b []byte
			if b, err = io.ReadAll(io.LimitReader(er, 16<<20)); err == nil {
				err = writeFile(filepath.Join(stateDir, n), string(b), 0o600)
			}
		default:
			err = nil // onbekend item: overslaan
		}
		if err != nil {
			return "", fail("terugzetten van %s mislukt: %v (vangnet: %s)", name, err, orNone(safety))
		}
	}
	msg := []string{}
	if full {
		// wachtwoorden van de databasegebruikers gelijk maken aan de teruggezette config
		pp, sp := envValue(envs["portal.env"], "DB_PASS"), envValue(envs["agent.env"], "STEPCA_DB_PASSWORD")
		var sql strings.Builder
		if envPwRe.MatchString(pp) {
			sql.WriteString("ALTER USER IF EXISTS 'portal'@'%' IDENTIFIED BY '" + pp + "';\n")
		}
		if envPwRe.MatchString(sp) {
			sql.WriteString("ALTER USER IF EXISTS 'stepca'@'%' IDENTIFIED BY '" + sp + "';\n")
			dbPassword = sp
		}
		if sql.Len() > 0 {
			sql.WriteString("FLUSH PRIVILEGES;\n")
			if err := dbLoad(strings.NewReader(sql.String())); err != nil {
				return "", fail("databasewachtwoorden bijwerken mislukt: %v", err)
			}
		}
	}
	// rechten op de databases van extra intermediates (die staan niet in elke dump)
	for _, c := range allCAs()[1:] {
		if err := ensureCADB(c); err != nil {
			msg = append(msg, err.Error())
		}
	}
	if merge.Len() > 0 {
		count := func() (int, int) {
			c, r := 0, 0
			for _, db := range caDBs() {
				c += max(countRows(db, "x509_certs"), 0)
				r += max(countRows(db, "revoked_x509_certs"), 0)
			}
			return c, r
		}
		bc, br := count()
		if err := dbLoad(&merge); err != nil {
			return "", fail("intrekkingen samenvoegen mislukt: %v (vangnet: %s)", err, orNone(safety))
		}
		ac, ar := count()
		nc, nr := ac-bc, ar-br
		if nc > 0 || nr > 0 {
			msg = append(msg, fmt.Sprintf("%d certificaat/certificaten en %d intrekking(en) van na de backup behouden", max(nc, 0), max(nr, 0)))
		}
	}

	// 5. starten
	step(4)
	_ = unitCtl("daemon-reload", "")
	if full {
		if err := unitCtl("start", "rzpki-portal.service"); err != nil {
			msg = append(msg, "portal starten mislukt: "+err.Error())
		}
	}
	for _, c := range allCAs() { // na een volledig herstel staat het teruggezette register er al
		if _, err := os.Stat(filepath.Join(quadletDir, caName(c)+".container")); err == nil && (full || caWas[c] == "running") {
			if err := unitCtl("start", caUnit(c)); err != nil {
				msg = append(msg, "intermediate CA "+caName(c)+" starten mislukt: "+err.Error())
			}
		}
	}
	if safety != "" {
		msg = append(msg, "vangnet-backup: "+safety)
	}
	return strings.Join(msg, "; "), nil
}

func orNone(s string) string {
	if s == "" {
		return "geen"
	}
	return s
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ HTTP
func backupPath(name string) (string, error) {
	if !bkNameRe.MatchString(name) {
		return "", fail("ongeldige bestandsnaam")
	}
	return filepath.Join(backupDir, name), nil
}

func backupList() (any, error) {
	type item struct {
		Name   string   `json:"name"`
		Size   int64    `json:"size"`
		Mtime  int64    `json:"mtime"`
		Header bkHeader `json:"header"`
		Error  string   `json:"error,omitempty"`
	}
	items := []item{}
	for _, n := range listFiles(backupDir, bkNameRe.MatchString) {
		p := filepath.Join(backupDir, n)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		it := item{Name: n, Size: st.Size(), Mtime: st.ModTime().Unix()}
		if f, err := os.Open(p); err == nil {
			if h, _, err := readBkHeader(f); err == nil {
				it.Header = h
			} else {
				it.Error = err.Error()
			}
			f.Close()
		}
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Mtime > items[j].Mtime })
	return map[string]any{"items": items, "dir": backupDir}, nil
}

func backupDownload(w http.ResponseWriter, name string) {
	p, err := backupPath(name)
	if err == nil {
		var f *os.File
		if f, err = os.Open(p); err == nil {
			defer f.Close()
			st, _ := f.Stat()
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
			_, _ = io.Copy(w, f)
			return
		}
	}
	writeJSON(w, 404, map[string]string{"error": "backup niet gevonden"})
}

// backupUpload slaat een geüploade backup op (alleen als de kop klopt).
func backupUpload(r *http.Request) (any, error) {
	name := r.URL.Query().Get("name")
	base := strings.TrimSuffix(filepath.Base(name), ".rzbak")
	base = regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(base, "_")
	if len(base) > 80 {
		base = base[:80]
	}
	name = "upload-" + time.Now().Format("20060102-150405") + "-" + strings.TrimLeft(base, "._-") + ".rzbak"
	p, err := backupPath(name)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, err
	}
	tmp := filepath.Join(backupDir, "."+name+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(f, http.MaxBytesReader(nil, r.Body, 8<<30))
	f.Close()
	if err == nil {
		var g *os.File
		if g, err = os.Open(tmp); err == nil {
			_, _, err = readBkHeader(g)
			g.Close()
		}
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, p); err != nil {
		return nil, err
	}
	return map[string]any{"name": name}, nil
}

func backupDelete(name string) (any, error) {
	p, err := backupPath(name)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(p); err != nil {
		return nil, fail("backup niet gevonden")
	}
	return map[string]any{"ok": true}, nil
}

type restoreReq struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Type string `json:"type"`
	Keep bool   `json:"keep"`
}

// backupCheck controleert of de herstelcode bij de backup hoort (zonder iets te veranderen).
func backupCheck(q restoreReq) (any, error) {
	p, err := backupPath(q.Name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fail("backup niet gevonden")
	}
	defer f.Close()
	h, _, err := readBkHeader(f)
	if err != nil {
		return nil, err
	}
	priv, err := privFromCode(q.Code)
	if err != nil {
		return nil, err
	}
	if bkFingerprint(priv.pub.raw) != h.FP {
		return nil, fail("deze herstelcode hoort niet bij deze backup (backup-sleutel %s)", h.FP)
	}
	return map[string]any{"header": h}, nil
}

func backupRestoreJob(q restoreReq) (any, error) {
	p, err := backupPath(q.Name)
	if err != nil {
		return nil, err
	}
	if q.Type != "full" && q.Type != "db" {
		return nil, fail("kies wat je wilt terugzetten (alles of alleen de databases)")
	}
	priv, err := privFromCode(q.Code)
	if err != nil {
		return nil, err
	}
	title := map[string]string{"full": "Volledige backup terugzetten", "db": "Databases terugzetten"}[q.Type]
	return startJob(title, restoreSteps, func(j *job) error {
		res, err := backupRestore(p, priv, restoreOpts{Type: q.Type, Keep: q.Keep, Safety: true, JobID: j.ID}, j.step)
		writeLastRestore(q, res, err)
		if err == nil && res != "" {
			j.setSteps(append(append([]string{}, restoreSteps...), "Klaar: "+res))
		}
		return err
	}), nil
}

func writeLastRestore(q restoreReq, res string, err error) {
	m := map[string]any{"name": q.Name, "type": q.Type, "at": time.Now().Unix(), "result": res, "ok": err == nil}
	if err != nil {
		m["error"] = err.Error()
	}
	b, _ := json.Marshal(m)
	_ = writeFile(filepath.Join(stateDir, "last-restore.json"), string(b), 0o600)
}

// ------------------------------------------------------------------ opdrachtregel
// rzpki-agent backup create|restore|info|prune  (gebruikt door rzpki-ops en install.sh --restore)
func backupCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "gebruik: rzpki-agent backup create|restore|info|prune …")
		return 2
	}
	die := func(err error) int { fmt.Fprintln(os.Stderr, "FOUT:", err); return 1 }
	fs := flag.NewFlagSet("backup "+args[0], flag.ContinueOnError)
	typ := fs.String("type", "full", "full of db")
	label := fs.String("label", "", "label in de bestandsnaam (a-z 0-9 -)")
	out := fs.String("out", "", "uitvoerbestand of - (standaard: backupmap)")
	in := fs.String("in", "", "backupbestand of -")
	keep := fs.Bool("keep", true, "intrekkingen van na de backup behouden")
	safety := fs.Bool("safety", true, "eerst een vangnet-backup maken")
	secretEnv := fs.String("secret-env", "", "versleutel met de sleutel uit deze omgevingsvariabele (herstelcode of 64 hex) in plaats van backup.pub")
	n := fs.Int("keep-last", 7, "aantal backups dat bewaard blijft (prune)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch args[0] {
	case "create":
		if !bkLabelRe.MatchString(*label) {
			return die(fail("ongeldig label"))
		}
		var pub *bkPub
		var err error
		if *secretEnv != "" {
			var k *bkPriv
			if k, err = privFromCode(os.Getenv(*secretEnv)); err == nil {
				pub = k.pub
			}
		} else {
			pub, err = loadBackupPub()
		}
		if err != nil {
			return die(err)
		}
		unlock, err := backupLock()
		if err != nil {
			return die(err)
		}
		defer unlock()
		if *out == "-" {
			if _, err := backupCreate(os.Stdout, pub, *typ, *label); err != nil {
				return die(err)
			}
			return 0
		}
		if *out != "" {
			return die(fail("--out ondersteunt alleen -"))
		}
		name, err := backupToDir(pub, *typ, *label)
		if err != nil {
			return die(err)
		}
		fmt.Println(filepath.Join(backupDir, name))
		return 0
	case "restore":
		priv, err := privFromCode(os.Getenv("RZPKI_BACKUP_CODE"))
		if err != nil {
			return die(err)
		}
		path := *in
		if path == "-" || path == "" {
			_ = os.MkdirAll(backupDir, 0o700)
			path = filepath.Join(backupDir, ".stdin-"+strconv.FormatInt(time.Now().UnixNano(), 36)+".rzbak")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return die(err)
			}
			_, err = io.Copy(f, os.Stdin)
			f.Close()
			defer os.Remove(path)
			if err != nil {
				return die(err)
			}
		}
		res, err := backupRestore(path, priv, restoreOpts{Type: *typ, Keep: *keep, Safety: *safety}, func(i int) {
			fmt.Fprintf(os.Stderr, "==> %s\n", restoreSteps[i])
		})
		if err != nil {
			return die(err)
		}
		if res != "" {
			fmt.Fprintln(os.Stderr, res)
		}
		return 0
	case "info":
		if fs.NArg() != 1 {
			return die(fail("geef een bestand op"))
		}
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return die(err)
		}
		defer f.Close()
		h, _, err := readBkHeader(f)
		if err != nil {
			return die(err)
		}
		b, _ := json.MarshalIndent(h, "", "  ")
		fmt.Println(string(b))
		return 0
	case "prune":
		// alleen eigen backups (rzpki-*.rzbak), nooit uploads; de nieuwste N blijven staan
		names := listFiles(backupDir, func(s string) bool { return strings.HasPrefix(s, "rzpki-") && bkNameRe.MatchString(s) })
		type fi struct {
			n string
			t int64
		}
		var l []fi
		for _, nm := range names {
			if st, err := os.Stat(filepath.Join(backupDir, nm)); err == nil {
				l = append(l, fi{nm, st.ModTime().UnixNano()})
			}
		}
		sort.Slice(l, func(i, j int) bool { return l[i].t > l[j].t })
		for i, x := range l {
			if i >= max(*n, 1) {
				_ = os.Remove(filepath.Join(backupDir, x.n))
				fmt.Println("verwijderd:", x.n)
			}
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "onbekend commando:", args[0])
	return 2
}
