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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	devDir   = env("RZPKI_DEV", "/tmp/rzdev")
	devBin   = env("RZPKI_DEV_BIN", "/usr/local/bin")
	devDB    = env("RZPKI_DEV_DB", "127.0.0.1:3306")
	devMu    sync.Mutex
	devRoot  bool
	devCA    *exec.Cmd
	devCAerr string
)

func devPath(p string) string {
	return strings.NewReplacer("/home/step", filepath.Join(devDir, "step")).Replace(p)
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
		case "rzpki-ca":
			if devCA != nil && devCA.ProcessState == nil {
				return "running"
			}
			if _, err := os.Stat(filepath.Join(quadletDir, "rzpki-ca.container")); err == nil {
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
		case "rzpki-ca.service":
			if (action == "stop" || action == "restart") && devCA != nil {
				_ = devCA.Process.Signal(syscall.SIGTERM)
				_, _ = devCA.Process.Wait()
				devCA = nil
			}
			if action == "start" || action == "restart" {
				lf, _ := os.OpenFile(filepath.Join(devDir, "step-ca.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				devCA = exec.Command(filepath.Join(devBin, "step-ca"), filepath.Join(devDir, "step/config/ca.json"))
				devCA.Stdout, devCA.Stderr = lf, lf
				if err := devCA.Start(); err != nil {
					return err
				}
				go func(c *exec.Cmd) { _ = c.Wait() }(devCA)
			}
		default:
			return fmt.Errorf("dev: onbekende unit %s", unit)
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

	stepRun = func(stdin, shell string) (string, error) {
		cmd := exec.Command("/bin/sh", "-c", devPath(shell))
		in := strings.ReplaceAll(devPath(stdin), "tcp(rzpki-db:3306)", "tcp("+devDB+")")
		return runCmd(cmd, in)
	}

	createCAVolume = func() {}
	containerLogs = func(name string, lines int) (string, error) {
		b, _ := os.ReadFile(filepath.Join(devDir, "step-ca.log"))
		if len(b) > 4000 {
			b = b[len(b)-4000:]
		}
		return string(b), nil
	}
	portalReloadCmd = func() error { return nil }
}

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
