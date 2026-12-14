package main

// Extra intermediates: naast de standaard-CA (rzpki-ca, database stepca, poort RZPKI_CA_PORT) kunnen er
// meer intermediates draaien, elk als eigen step-ca-container rzpki-ca-<naam> met een eigen volume,
// database stepca_<naam> en hostpoort. Het register staat in stateDir/cas.json (naam -> poort).
// Lege naam = de standaard-CA.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
)

var (
	caSlugRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
	casMu    sync.Mutex
)

func casFile() string { return filepath.Join(stateDir, "cas.json") }

// extraCAs: naam -> hostpoort van de extra intermediates.
func extraCAs() map[string]string {
	casMu.Lock()
	defer casMu.Unlock()
	m := map[string]string{}
	if b, err := os.ReadFile(casFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	for k := range m {
		if !caSlugRe.MatchString(k) {
			delete(m, k)
		}
	}
	return m
}

func saveExtraCAs(m map[string]string) error {
	casMu.Lock()
	defer casMu.Unlock()
	b, _ := json.MarshalIndent(m, "", "  ")
	return writeFile(casFile(), string(b), 0o600)
}

// allCAs: "" (standaard) plus de extra namen, gesorteerd.
func allCAs() []string {
	var s []string
	for k := range extraCAs() {
		s = append(s, k)
	}
	sort.Strings(s)
	return append([]string{""}, s...)
}

func caName(slug string) string {
	if slug == "" {
		return "rzpki-ca"
	}
	return "rzpki-ca-" + slug
}

func caUnit(slug string) string { return caName(slug) + ".service" }

func caDB(slug string) string {
	if slug == "" {
		return "stepca"
	}
	return "stepca_" + slug
}

// checkCA controleert de naam en (voor een extra CA) dat hij in het register staat.
func checkCA(slug string) error {
	if slug == "" {
		return nil
	}
	if !caSlugRe.MatchString(slug) {
		return fail("ongeldige CA-naam %q (kleine letters en cijfers, 2-16 tekens)", slug)
	}
	if _, ok := extraCAs()[slug]; !ok {
		return fail("onbekende CA %q", slug)
	}
	return nil
}

func caPortOf(slug string) string {
	if slug == "" {
		return caPort
	}
	return extraCAs()[slug]
}

// registerCA kiest een vrije hostpoort (vanaf de standaardpoort + 1) en zet de CA in het register.
// Bestaat hij al, dan blijft zijn poort.
func registerCA(slug string) (string, error) {
	if !caSlugRe.MatchString(slug) || slug == "main" {
		return "", fail("ongeldige CA-naam %q (kleine letters en cijfers, 2-16 tekens, niet 'main')", slug)
	}
	m := extraCAs()
	if p, ok := m[slug]; ok {
		return p, nil
	}
	used := map[string]bool{caPort: true}
	for _, p := range m {
		used[p] = true
	}
	base, _ := strconv.Atoi(caPort)
	// install.sh opent 9001-9020 in de firewall (20 extra intermediates)
	for p := base + 1; p <= base+20; p++ {
		ps := strconv.Itoa(p)
		if used[ps] {
			continue
		}
		l, err := net.Listen("tcp", ":"+ps)
		if err != nil {
			continue // bezet door iets anders
		}
		l.Close()
		m[slug] = ps
		if err := saveExtraCAs(m); err != nil {
			return "", err
		}
		return ps, nil
	}
	return "", fail("geen vrije poort gevonden na %s", caPort)
}

// ensureCADB maakt de database van een CA en geeft de step-ca- en portalgebruiker rechten.
func ensureCADB(slug string) error {
	db := caDB(slug)
	sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`;\nGRANT ALL PRIVILEGES ON `%s`.* TO 'stepca'@'%%';\n"+
		"GRANT SELECT ON `%s`.* TO 'portal'@'%%';\nFLUSH PRIVILEGES;\n", db, db, db)
	if _, err := dbQuery(sql); err != nil {
		return fail("database %s aanmaken mislukt: %v", db, err)
	}
	return nil
}

// caList voor het portal: naam, poort en status van elke CA.
func caList() (any, error) {
	var out []map[string]any
	for _, s := range allCAs() {
		out = append(out, map[string]any{"ca": s, "container": caName(s), "port": caPortOf(s), "state": containerState(caName(s)), "db": caDB(s)})
	}
	return map[string]any{"cas": out}, nil
}
