//go:build dev

package main

// Ontwikkel-/testmodus (go build -tags dev): vervangt Podman en systemd door lokale processen,
// zodat de echte agent-logica zonder containers getest kan worden. NIET voor productie.
//
//	RZPKI_DEV=/tmp/rzdev      werkmap (root/ca = "tmpfs", root/vault = volume, step = CA-volume)
//	RZPKI_DEV_BIN=/pad/bin    map met rzpki-root, rzpki-vault, step en step-ca
//	RZPKI_DEV_DB=host:port    MariaDB voor step-ca (standaard 127.0.0.1:3306)

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	devDir  = env("RZPKI_DEV", "/tmp/rzdev")
	devBin  = env("RZPKI_DEV_BIN", "/usr/local/bin")
	devDB   = env("RZPKI_DEV_DB", "127.0.0.1:3306")
	devMu   sync.Mutex
	devRoot bool
	devCAs  = map[string]*exec.Cmd{}     // containernaam -> step-ca-proces
	devDone = map[string]chan struct{}{} // containernaam -> gesloten als het proces stopt
)

// devStep: de map die in productie het volume van die CA is.
func devStep(slug string) string {
	if slug == "" {
		return filepath.Join(devDir, "step")
	}
	return filepath.Join(devDir, "step-"+slug)
}

func devPath(slug, p string) string {
	return strings.NewReplacer("/home/step", devStep(slug)).Replace(p)
}

func devSlug(container string) (string, bool) {
	if container == "rzpki-ca" {
		return "", true
	}
	s, ok := strings.CutPrefix(container, "rzpki-ca-")
	return s, ok
}

func init() {
	_ = os.MkdirAll(filepath.Join(devDir, "root/vault"), 0o700)
	_ = os.MkdirAll(filepath.Join(devDir, "step"), 0o700)
	os.Setenv("PATH", devBin+":"+os.Getenv("PATH"))

	containerState = func(name string) string {
		devMu.Lock()
		defer devMu.Unlock()
		switch name {
		case "rzpki-root":
			if devRoot {
				return "running"
			}
			if _, err := os.Stat(filepath.Join(quadletDir, "rzpki-root.container")); err == nil {
				return "stopped"
			}
			return "absent"
		}
		if _, ok := devSlug(name); ok {
			if c := devCAs[name]; c != nil {
				select {
				case <-devDone[name]:
				default:
					return "running"
				}
			}
			if _, err := os.Stat(filepath.Join(quadletDir, name+".container")); err == nil {
				return "stopped"
			}
			return "absent"
		}
		return "running"
	}

	unitCtl = func(action, unit string) error {
		devMu.Lock()
		defer devMu.Unlock()
		if action == "daemon-reload" {
			return nil
		}
		switch unit {
		case "rzpki-root.service":
			ca := filepath.Join(devDir, "root/ca")
			if action == "stop" || action == "restart" {
				_ = os.RemoveAll(ca) // tmpfs verdwijnt
				devRoot = false
			}
			if action == "start" || action == "restart" {
				_ = os.MkdirAll(ca, 0o700)
				devRoot = true
			}
		case "rzpki-portal.service", "rzpki-db.service":
			// dev: het portal (php -S) en MariaDB draaien los
		default:
			name := strings.TrimSuffix(unit, ".service")
			slug, ok := devSlug(name)
			if !ok {
				return fmt.Errorf("dev: onbekende unit %s", unit)
			}
			if c := devCAs[name]; (action == "stop" || action == "restart") && c != nil && c.Process != nil {
				_ = c.Process.Signal(syscall.SIGTERM)
				select {
				case <-devDone[name]:
				case <-time.After(10 * time.Second):
					_ = c.Process.Kill()
					<-devDone[name]
				}
				delete(devCAs, name)
			}
			if action == "start" || action == "restart" {
				lf, _ := os.OpenFile(devLog(name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				c := exec.Command(filepath.Join(devBin, "step-ca"), filepath.Join(devStep(slug), "config/ca.json"))
				c.Stdout, c.Stderr = lf, lf
				if err := c.Start(); err != nil {
					return err
				}
				devCAs[name] = c
				done := make(chan struct{})
				devDone[name] = done
				go func(c *exec.Cmd) { _ = c.Wait(); close(done) }(c)
			}
		}
		return nil
	}

	containerExec = func(container, stdin string, envs []string, prog string, args ...string) (string, error) {
		if container != "rzpki-root" {
			return "", fmt.Errorf("dev: exec in %s niet ondersteund", container)
		}
		if containerState("rzpki-root") != "running" {
			return "", fail("container rzpki-root draait niet")
		}
		if os.Getenv("RZPKI_DEV_SLOW") != "" { // om de voortgangsbalk te kunnen zien
			time.Sleep(900 * time.Millisecond)
		}
		cmd := exec.Command(filepath.Join(devBin, prog), args...)
		cmd.Env = append(os.Environ(), "RZPKI_CA_DIR="+filepath.Join(devDir, "root/ca"),
			"RZPKI_VAULT_DIR="+filepath.Join(devDir, "root/vault"))
		cmd.Env = append(cmd.Env, envs...)
		return runCmd(cmd, stdin)
	}

	stepRun = func(slug, stdin, shell string) (string, error) {
		cmd := exec.Command("/bin/sh", "-c", devPath(slug, shell))
		in := strings.ReplaceAll(devPath(slug, stdin), "tcp(rzpki-db:3306)", "tcp("+devDB+")")
		if slug != "" { // zonder containers luistert elke step-ca direct op zijn hostpoort
			in = strings.ReplaceAll(in, `"address":":9000"`, `"address":":`+caPortOf(slug)+`"`)
		}
		return runCmd(cmd, in)
	}

	createCAVolume = func(slug string) { _ = os.MkdirAll(devStep(slug), 0o700) }

	// backup/herstel: lokale MariaDB (als root) en mappen in plaats van Podman-volumes
	devVol := func(name string) string {
		if slug, ok := devSlug(name); ok {
			return devStep(slug)
		}
		switch name {
		case "rzpki-root":
			return filepath.Join(devDir, "root/vault")
		case "rzpki-portal":
			return os.Getenv("RZPKI_DEV_PORTAL")
		}
		return ""
	}
	dbDump = func(db string, w io.Writer) error {
		return runStream(nil, w, "mariadb-dump", "-uroot", "--single-transaction", "--routines", "--triggers", "--add-drop-database", "--databases", db)
	}
	dbDumpRows = func(db string, tables []string, w io.Writer) error {
		return runStream(nil, w, "mariadb-dump", append([]string{"-uroot", "--single-transaction", "--no-create-info", "--insert-ignore",
			"--skip-add-locks", "--skip-disable-keys", db}, tables...)...)
	}
	dbLoad = func(r io.Reader) error { return runStream(r, io.Discard, "mariadb", "-uroot") }
	dbQuery = func(sql string) (string, error) {
		var b strings.Builder
		err := runStream(strings.NewReader(sql), &b, "mariadb", "-uroot", "-N", "-B")
		return b.String(), err
	}
	volumeExists = func(name string) bool { d := devVol(name); return d != "" && dirExists(d) }
	volumeExport = func(name string, w io.Writer) error {
		return runStream(nil, w, "tar", "-C", devVol(name), "-cf", "-", ".")
	}
	volumeReplace = func(name string, r io.Reader) error {
		d := devVol(name)
		if d == "" {
			return fmt.Errorf("dev: onbekend volume %s", name)
		}
		_ = os.RemoveAll(d)
		_ = os.MkdirAll(d, 0o700)
		return runStream(r, io.Discard, "tar", "-C", d, "-xf", "-")
	}
	containerLogs = func(name string, lines int) (string, error) {
		b, _ := os.ReadFile(devLog(name))
		if len(b) > 4000 {
			b = b[len(b)-4000:]
		}
		return string(b), nil
	}
	portalReloadCmd = func() error { return nil }
}

func devLog(container string) string {
	if container == "rzpki-ca" {
		return filepath.Join(devDir, "step-ca.log")
	}
	return filepath.Join(devDir, container+".log")
}

func dirExists(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

func runCmd(cmd *exec.Cmd, stdin string) (string, error) {
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.LastIndex(msg, "FOUT:"); i >= 0 {
			msg = strings.TrimSpace(msg[i+5:])
		}
		return out.String(), fail("%s mislukt: %s", filepath.Base(cmd.Path), msg)
	}
	return out.String(), nil
}
