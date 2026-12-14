package main

// Alles wat de host (rootless Podman + systemd --user) aanraakt loopt via deze functievariabelen.
// dev.go (alleen met `-tags dev`) vervangt ze door lokale processen, zodat de agent zonder Podman
// getest kan worden. De productie-binary bevat dev.go niet.

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	// containerState geeft running / exited / stopped / absent.
	containerState = podmanState

	// unitCtl voert systemctl --user <action> <unit> uit (start, stop, restart, daemon-reload).
	unitCtl = func(action, unit string) error {
		if action == "daemon-reload" {
			return systemctl("daemon-reload")
		}
		return systemctl(action, unit)
	}

	// containerExec voert een programma uit in een draaiende container, met stdin en env (K=V).
	containerExec = func(container, stdin string, env []string, prog string, args ...string) (string, error) {
		a := []string{"exec", "-i"}
		for _, e := range env {
			a = append(a, "-e", e)
		}
		a = append(a, container, prog)
		return run(stdin, "podman", append(a, args...)...)
	}

	// stepRun draait een shell-script in een tijdelijke step-ca-container met het CA-volume.
	// slug: "" = standaard-CA (volume rzpki-ca), anders het volume van die extra intermediate.
	stepRun = func(slug, stdin string, shell string) (string, error) {
		return run(stdin, "podman", "run", "--rm", "-i", "--network=none", "-v", caName(slug)+":/home/step:Z",
			"--entrypoint", "/bin/sh", stepImage, "-c", shell)
	}

	createCAVolume = func(slug string) { _, _ = run("", "podman", "volume", "create", "--ignore", caName(slug)) }

	containerLogs = func(name string, lines int) (string, error) {
		out, err := run("", "podman", "logs", "--tail", strconv.Itoa(lines), name)
		if err == nil && strings.TrimSpace(out) != "" {
			return out, nil
		}
		// Quadlet-containers draaien met --rm: na een crash is de container weg,
		// maar de uitvoer staat nog in de journal (log-driver journald).
		jout, jerr := run("", "journalctl", "CONTAINER_NAME="+name, "-n", strconv.Itoa(lines), "--no-pager", "-o", "cat")
		if jerr == nil && strings.TrimSpace(jout) != "" {
			return jout, nil
		}
		return out, err
	}

	// ---- backup en herstel (streams, zodat grote volumes niet in het geheugen hoeven)
	dbDump = func(db string, w io.Writer) error {
		return runStream(nil, w, "podman", "exec", "rzpki-db", "sh", "-c",
			`exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --routines --triggers --add-drop-database --databases "$0"`, db)
	}
	// dbDumpRows: alleen de rijen (INSERT IGNORE) van enkele tabellen, om ze later samen te voegen.
	dbDumpRows = func(db string, tables []string, w io.Writer) error {
		args := []string{"exec", "rzpki-db", "sh", "-c",
			`exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --no-create-info --insert-ignore --skip-add-locks --skip-disable-keys "$0" "$@"`, db}
		return runStream(nil, w, "podman", append(args, tables...)...)
	}
	dbLoad = func(r io.Reader) error {
		return runStream(r, io.Discard, "podman", "exec", "-i", "rzpki-db", "sh", "-c", `exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"`)
	}
	dbQuery = func(sql string) (string, error) {
		var out bytes.Buffer
		err := runStream(strings.NewReader(sql), &out, "podman", "exec", "-i", "rzpki-db", "sh", "-c", `exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" -N -B`)
		return out.String(), err
	}
	volumeExists = func(name string) bool {
		_, err := run("", "podman", "volume", "exists", name)
		return err == nil
	}
	volumeExport = func(name string, w io.Writer) error {
		return runStream(nil, w, "podman", "volume", "export", name)
	}
	volumeReplace = func(name string, r io.Reader) error {
		_, _ = run("", "podman", "volume", "rm", "-f", name)
		if _, err := run("", "podman", "volume", "create", name); err != nil {
			return err
		}
		return runStream(r, io.Discard, "podman", "volume", "import", name, "-")
	}

	portalReloadCmd = func() error {
		_, err := run("", "podman", "exec", "rzpki-portal", "apachectl", "-k", "graceful")
		return err
	}
)

func systemctl(args ...string) error {
	_, err := run("", "systemctl", append([]string{"--user"}, args...)...)
	return err
}

func podmanState(name string) string {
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

// runStream: als run(), maar met stdin/stdout als stroom (voor dumps en volumes).
func runStream(stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err := cmd.Run()
	log.Printf("exec %s %s -> err=%v", name, strings.Join(redact(args), " "), err)
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return fail("%s mislukt: %s", name, msg)
	}
	return nil
}
