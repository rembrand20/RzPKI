// rzpki ssh - SSH-certificaten van de Rz//PKI SSH-CA.
//
//	rzpki ssh login [--key ~/.ssh/id_ed25519.pub] [--principal a,b] [--hours N]
//	rzpki ssh host  [--key /etc/ssh/ssh_host_ed25519_key.pub] [--name a,b] [--days N] [--install]
//	rzpki ssh trust [--pattern '*.thuis.lan']
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type sshInfo struct {
	Enabled bool   `json:"enabled"`
	UserCA  string `json:"user_ca"`
	HostCA  string `json:"host_ca"`
	Pattern string `json:"host_pattern"`
}

type sshCert struct {
	Certificate string   `json:"certificate"`
	ValidBefore string   `json:"valid_before"`
	Principals  []string `json:"principals"`
	UserCA      string   `json:"user_ca"`
}

func cmdSSH(args []string) error {
	if len(args) == 0 {
		return errors.New("gebruik: rzpki ssh login | host | trust")
	}
	switch args[0] {
	case "login", "user":
		return sshLogin(args[1:])
	case "host":
		return sshHost(args[1:])
	case "trust":
		return sshTrust(args[1:])
	}
	return fmt.Errorf("onbekend: rzpki ssh %s (login, host of trust)", args[0])
}

func sshClient() (*client, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	return newClient(cfg), nil
}

// certPath: id_ed25519.pub -> id_ed25519-cert.pub (zo vindt OpenSSH het vanzelf)
func certPath(pub string) string {
	return strings.TrimSuffix(pub, ".pub") + "-cert.pub"
}

func readPub(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	if strings.Contains(line, "PRIVATE KEY") {
		return "", fmt.Errorf("%s is een privésleutel; geef het .pub-bestand", path)
	}
	return line, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, p)
	}
	return out
}

func sshLogin(args []string) error {
	fs := flag.NewFlagSet("ssh login", flag.ExitOnError)
	key := fs.String("key", "", "publieke sleutel (standaard ~/.ssh/id_ed25519.pub, id_ecdsa.pub of id_rsa.pub)")
	pr := fs.String("principal", "", "Linux-gebruikers (alleen beheerders; standaard je eigen gebruikersnaam)")
	hours := fs.Int("hours", 0, "geldigheid in uren (standaard de instelling van het portal)")
	_ = fs.Parse(args)
	if *key == "" {
		home, _ := os.UserHomeDir()
		for _, n := range []string{"id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"} {
			if p := filepath.Join(home, ".ssh", n); fileExists(p) {
				*key = p
				break
			}
		}
		if *key == "" {
			return errors.New("geen SSH-sleutel gevonden in ~/.ssh; maak er een met: ssh-keygen -t ed25519")
		}
	}
	pub, err := readPub(*key)
	if err != nil {
		return err
	}
	c, err := sshClient()
	if err != nil {
		return err
	}
	var r sshCert
	body := map[string]any{"public_key": pub, "hours": *hours, "principals": splitList(*pr)}
	if err := c.do("POST", "/api/v1/ssh/user", body, &r); err != nil {
		return err
	}
	out := certPath(*key)
	if err := os.WriteFile(out, []byte(r.Certificate+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Certificaat: %s\nPrincipals:  %s\nGeldig tot:  %s\n", out, strings.Join(r.Principals, ", "), r.ValidBefore)
	if os.Getenv("SSH_AUTH_SOCK") != "" {
		priv := strings.TrimSuffix(*key, ".pub")
		if fileExists(priv) && exec.Command("ssh-add", priv).Run() == nil {
			fmt.Println("Toegevoegd aan ssh-agent.")
		} else {
			fmt.Println("Gebruik je ssh-agent? Voeg de sleutel opnieuw toe: ssh-add " + priv)
		}
	}
	return nil
}

func fileExists(p string) bool { st, err := os.Stat(p); return err == nil && !st.IsDir() }

func sshHost(args []string) error {
	fs := flag.NewFlagSet("ssh host", flag.ExitOnError)
	key := fs.String("key", "/etc/ssh/ssh_host_ed25519_key.pub", "publieke hostsleutel")
	names := fs.String("name", "", "hostnamen en IP-adressen waarmee clients verbinden (standaard de hostnaam)")
	days := fs.Int("days", 0, "geldigheid in dagen (standaard de instelling van het portal)")
	install := fs.Bool("install", false, "sshd instellen: hostcertificaat gebruiken en gebruikerscertificaten vertrouwen")
	_ = fs.Parse(args)
	if runtime.GOOS == "windows" {
		return errors.New("rzpki ssh host is voor Linux-servers")
	}
	if *install && !isAdmin() {
		return errors.New("--install moet als root (sudo)")
	}
	if *names == "" {
		h, _ := os.Hostname()
		list := []string{h}
		if out, err := exec.Command("hostname", "-f").Output(); err == nil {
			if f := strings.TrimSpace(string(out)); f != "" && f != h {
				list = append(list, f)
			}
		}
		*names = strings.Join(list, ",")
	}
	pub, err := readPub(*key)
	if err != nil {
		return err
	}
	c, err := sshClient()
	if err != nil {
		return err
	}
	var r sshCert
	if err := c.do("POST", "/api/v1/ssh/host", map[string]any{"public_key": pub, "hostnames": splitList(*names), "days": *days}, &r); err != nil {
		return err
	}
	out := certPath(*key)
	if err := os.WriteFile(out, []byte(r.Certificate+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Hostcertificaat: %s\nNamen:           %s\nGeldig tot:      %s\n", out, strings.Join(r.Principals, ", "), r.ValidBefore)
	if !*install {
		fmt.Printf("\nZet in sshd_config:\n  HostCertificate %s\nof draai: sudo rzpki ssh host --install\n", out)
		return nil
	}
	var info sshInfo
	if err := c.do("GET", "/api/v1/ssh", nil, &info); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/ssh/rzpki_user_ca.pub", []byte(info.UserCA+"\n"), 0o644); err != nil {
		return err
	}
	conf := fmt.Sprintf("# Beheerd door rzpki ssh host --install\nHostCertificate %s\nTrustedUserCAKeys /etc/ssh/rzpki_user_ca.pub\n", out)
	if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0o755); err != nil {
		return err
	}
	if b, _ := os.ReadFile("/etc/ssh/sshd_config"); !strings.Contains(string(b), "sshd_config.d") {
		fmt.Println("LET OP: /etc/ssh/sshd_config leest sshd_config.d niet in; zet bovenaan: Include /etc/ssh/sshd_config.d/*.conf")
	}
	if err := os.WriteFile("/etc/ssh/sshd_config.d/50-rzpki.conf", []byte(conf), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		_ = os.Remove("/etc/ssh/sshd_config.d/50-rzpki.conf")
		return fmt.Errorf("sshd -t keurt de configuratie af (teruggedraaid): %s", strings.TrimSpace(string(out)))
	}
	if exec.Command("systemctl", "reload", "sshd").Run() != nil {
		_ = exec.Command("systemctl", "reload", "ssh").Run()
	}
	fmt.Println("sshd gebruikt nu het hostcertificaat en vertrouwt gebruikerscertificaten van Rz//PKI.")
	return nil
}

func sshTrust(args []string) error {
	fs := flag.NewFlagSet("ssh trust", flag.ExitOnError)
	pattern := fs.String("pattern", "", "hostpatroon (standaard *.<domein van het portal>,<domein>, zoals het portal het opgeeft)")
	_ = fs.Parse(args)
	c, err := sshClient()
	if err != nil {
		return err
	}
	var info sshInfo
	if err := c.do("GET", "/api/v1/ssh", nil, &info); err != nil {
		return err
	}
	if !info.Enabled || info.HostCA == "" {
		return errors.New("de SSH-CA staat nog niet aan in het portal")
	}
	if *pattern == "" {
		*pattern = info.Pattern
	}
	if *pattern == "" {
		*pattern = "*"
	}
	line := "@cert-authority " + *pattern + " " + info.HostCA
	file := "/etc/ssh/ssh_known_hosts"
	if !isAdmin() || runtime.GOOS == "windows" {
		home, _ := os.UserHomeDir()
		file = filepath.Join(home, ".ssh", "known_hosts")
		_ = os.MkdirAll(filepath.Dir(file), 0o700)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), info.HostCA) {
		fmt.Println("Staat al in", file)
		return nil
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if len(b) > 0 && !strings.HasSuffix(string(b), "\n") {
		line = "\n" + line
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		return err
	}
	fmt.Printf("Toegevoegd aan %s:\n  %s\n", file, line)
	return nil
}
