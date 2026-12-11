package main

// Netwerkscan: zoekt TLS-diensten op bekende poorten en beoordeelt het certificaat
// (verloopdatum, keten, vertrouwd door deze PKI of publiek, naam). Draait los van de
// actie-lock zodat de PKI bruikbaar blijft tijdens een scan.

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type scanRoot struct {
	Label string `json:"label"`
	PEM   string `json:"pem"`
}

type scanReq struct {
	Targets       []string   `json:"targets"`
	Ports         []int      `json:"ports"`
	Roots         []scanRoot `json:"roots"`
	Intermediates []string   `json:"intermediates"`
	TimeoutMs     int        `json:"timeout_ms"`
	Workers       int        `json:"workers"`
}

type scanCert struct {
	Subject    string   `json:"subject"`
	CN         string   `json:"cn"`
	Issuer     string   `json:"issuer"`
	IssuerCN   string   `json:"issuer_cn"`
	Serial     string   `json:"serial"`
	NotBefore  int64    `json:"not_before"`
	NotAfter   int64    `json:"not_after"`
	SHA256     string   `json:"sha256"`
	Names      []string `json:"names"`
	IsCA       bool     `json:"is_ca"`
	SelfSigned bool     `json:"self_signed"`
	Key        string   `json:"key"`
	SigAlg     string   `json:"sig_alg"`
}

type scanResult struct {
	Host       string     `json:"host"` // zoals opgegeven of het IP
	IP         string     `json:"ip"`
	Port       int        `json:"port"`
	Name       string     `json:"name"` // gebruikte SNI-naam (hostnaam of reverse DNS)
	TLS        bool       `json:"tls"`
	Error      string     `json:"error,omitempty"`
	Version    string     `json:"version,omitempty"`
	Chain      []scanCert `json:"chain,omitempty"`
	LeafPEM    string     `json:"leaf_pem,omitempty"`
	Trust      string     `json:"trust,omitempty"` // rzpki | public | incomplete | selfsigned | untrusted
	TrustedBy  string     `json:"trusted_by,omitempty"`
	TrustError string     `json:"trust_error,omitempty"`
	NameOK     bool       `json:"name_ok"`
	Problems   []string   `json:"problems,omitempty"`
}

type scanState struct {
	ID       string       `json:"id"`
	Running  bool         `json:"running"`
	Started  int64        `json:"started"`
	Finished int64        `json:"finished"`
	Total    int          `json:"total"`
	Done     int          `json:"done"`
	Found    int          `json:"found"`
	Error    string       `json:"error,omitempty"`
	Results  []scanResult `json:"results,omitempty"`
}

var (
	scanMu  sync.Mutex
	scanCur scanState
)

type probe struct {
	host     string // opgegeven naam of IP
	ip       string
	port     int
	explicit bool // vast adres: ook rapporteren als hij dicht is of geen TLS praat
}

const maxProbes = 50000

func expandTargets(targets []string, ports []int) ([]probe, error) {
	var out []probe
	seen := map[string]bool{}
	add := func(p probe) error {
		k := p.host + "|" + strconv.Itoa(p.port)
		if seen[k] {
			return nil
		}
		seen[k] = true
		out = append(out, p)
		if len(out) > maxProbes {
			return fail("te veel adressen en poorten (max %d); maak de bereiken kleiner", maxProbes)
		}
		return nil
	}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		// host:poort (geen IPv6)
		if h, ps, err := net.SplitHostPort(t); err == nil {
			port, e := strconv.Atoi(ps)
			if e != nil || port < 1 || port > 65535 || !validHost(h) {
				return nil, fail("ongeldig adres: %s", t)
			}
			if err := add(probe{host: h, port: port, explicit: true}); err != nil {
				return nil, err
			}
			continue
		}
		var ips []net.IP
		switch {
		case strings.Contains(t, "/"):
			ip, n, err := net.ParseCIDR(t)
			if err != nil || ip.To4() == nil {
				return nil, fail("ongeldig bereik: %s (alleen IPv4, bijv. 192.168.2.0/24)", t)
			}
			ones, _ := n.Mask.Size()
			if ones < 16 {
				return nil, fail("bereik %s is te groot (kleinste is /16)", t)
			}
			start := binary.BigEndian.Uint32(n.IP.To4())
			size := uint32(1) << (32 - ones)
			for i := uint32(0); i < size; i++ {
				if size > 2 && (i == 0 || i == size-1) {
					continue // netwerk- en broadcastadres
				}
				b := make(net.IP, 4)
				binary.BigEndian.PutUint32(b, start+i)
				ips = append(ips, b)
			}
		case strings.Contains(t, "-") && net.ParseIP(strings.SplitN(t, "-", 2)[0]) != nil:
			parts := strings.SplitN(t, "-", 2)
			a := net.ParseIP(parts[0]).To4()
			var b net.IP
			if n, err := strconv.Atoi(parts[1]); err == nil && a != nil {
				b = net.IPv4(a[0], a[1], a[2], byte(n)).To4()
				if n < 0 || n > 255 {
					b = nil
				}
			} else {
				b = net.ParseIP(parts[1]).To4()
			}
			if a == nil || b == nil || binary.BigEndian.Uint32(b) < binary.BigEndian.Uint32(a) || binary.BigEndian.Uint32(b)-binary.BigEndian.Uint32(a) > 65535 {
				return nil, fail("ongeldig bereik: %s (bijv. 192.168.2.10-50)", t)
			}
			for i := binary.BigEndian.Uint32(a); i <= binary.BigEndian.Uint32(b); i++ {
				x := make(net.IP, 4)
				binary.BigEndian.PutUint32(x, i)
				ips = append(ips, x)
			}
		default:
			if !validHost(t) {
				return nil, fail("ongeldig adres: %s", t)
			}
			explicit := net.ParseIP(t) == nil // een hostnaam is een bewust gekozen apparaat
			for _, p := range ports {
				if err := add(probe{host: t, port: p, explicit: explicit}); err != nil {
					return nil, err
				}
			}
			continue
		}
		for _, ip := range ips {
			for _, p := range ports {
				if err := add(probe{host: ip.String(), ip: ip.String(), port: p}); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func scanStart(q scanReq) (any, error) {
	if len(q.Ports) == 0 {
		return nil, fail("geen poorten opgegeven")
	}
	for _, p := range q.Ports {
		if p < 1 || p > 65535 {
			return nil, fail("ongeldige poort: %d", p)
		}
	}
	probes, err := expandTargets(q.Targets, q.Ports)
	if err != nil {
		return nil, err
	}
	if len(probes) == 0 {
		return nil, fail("geen adressen om te scannen")
	}
	own := x509.NewCertPool()
	labels := map[string]string{}
	for _, r := range q.Roots {
		for _, c := range parsePEMs(r.PEM) {
			own.AddCert(c)
			labels[string(c.Raw)] = r.Label
		}
	}
	known := parsePEMs(strings.Join(q.Intermediates, "\n"))
	sys, _ := x509.SystemCertPool()
	if sys == nil {
		sys = x509.NewCertPool()
	}
	timeout := time.Duration(q.TimeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond || timeout > 10*time.Second {
		timeout = 800 * time.Millisecond
	}
	workers := q.Workers
	if workers < 1 || workers > 256 {
		workers = 64
	}

	scanMu.Lock()
	if scanCur.Running {
		scanMu.Unlock()
		return nil, fail("er loopt al een scan")
	}
	id := strconv.FormatInt(time.Now().Unix(), 10) + "-" + strconv.Itoa(rand.Intn(100000))
	scanCur = scanState{ID: id, Running: true, Started: time.Now().Unix(), Total: len(probes)}
	scanMu.Unlock()

	go func() {
		rand.Shuffle(len(probes), func(i, j int) { probes[i], probes[j] = probes[j], probes[i] })
		ptr := &ptrCache{m: map[string]string{}}
		ch := make(chan probe)
		var wg sync.WaitGroup
		var resMu sync.Mutex
		var results []scanResult
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for p := range ch {
					r, ok := scanOne(p, timeout, ptr, own, labels, known, sys)
					scanMu.Lock()
					scanCur.Done++
					if ok {
						scanCur.Found++
					}
					scanMu.Unlock()
					if ok {
						resMu.Lock()
						results = append(results, r)
						resMu.Unlock()
					}
				}
			}()
		}
		for _, p := range probes {
			ch <- p
		}
		close(ch)
		wg.Wait()
		sort.Slice(results, func(i, j int) bool {
			a, b := net.ParseIP(results[i].IP), net.ParseIP(results[j].IP)
			if a != nil && b != nil && !a.Equal(b) {
				return binary.BigEndian.Uint32(a.To4()) < binary.BigEndian.Uint32(b.To4())
			}
			if results[i].Host != results[j].Host {
				return results[i].Host < results[j].Host
			}
			return results[i].Port < results[j].Port
		})
		scanMu.Lock()
		scanCur.Running = false
		scanCur.Finished = time.Now().Unix()
		scanCur.Results = results
		scanMu.Unlock()
	}()
	return map[string]any{"id": id, "total": len(probes)}, nil
}

func scanStatus(withResults bool) (any, error) {
	scanMu.Lock()
	defer scanMu.Unlock()
	s := scanCur
	if !withResults {
		s.Results = nil
	}
	return s, nil
}

type ptrCache struct {
	mu sync.Mutex
	m  map[string]string
}

func (c *ptrCache) lookup(ip string) string {
	c.mu.Lock()
	if v, ok := c.m[ip]; ok {
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	name := ""
	if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
		name = strings.TrimSuffix(names[0], ".")
	}
	c.mu.Lock()
	c.m[ip] = name
	c.mu.Unlock()
	return name
}

func scanOne(p probe, timeout time.Duration, ptr *ptrCache, own *x509.CertPool, labels map[string]string,
	known []*x509.Certificate, sys *x509.CertPool) (scanResult, bool) {
	r := scanResult{Host: p.host, IP: p.ip, Port: p.port}
	addr := net.JoinHostPort(p.host, strconv.Itoa(p.port))
	d := net.Dialer{Timeout: timeout}
	if net.ParseIP(p.host) == nil {
		d.Timeout = timeout * 3 // naam opzoeken kost extra tijd
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		if p.explicit {
			r.Error = "niet bereikbaar: " + shortNetErr(err)
			return r, true
		}
		return r, false
	}
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		r.IP = ra.IP.String()
	}
	_ = conn.Close()
	sni := ""
	if net.ParseIP(p.host) == nil {
		sni = p.host
	} else {
		sni = ptr.lookup(r.IP)
	}
	state, err := handshake(addr, sni, timeout)
	if err != nil && sni != "" && net.ParseIP(p.host) != nil {
		sni = "" // reverse-DNS-naam werkt niet: zonder SNI proberen
		state, err = handshake(addr, "", timeout)
	}
	r.Name = sni
	if err != nil {
		if p.explicit {
			r.Error = "geen TLS: " + shortNetErr(err)
			return r, true
		}
		return r, false
	}
	r.TLS = true
	r.Version = tls.VersionName(state.Version)
	certs := state.PeerCertificates
	if len(certs) == 0 {
		r.Error = "server stuurt geen certificaat"
		return r, true
	}
	for _, c := range certs {
		r.Chain = append(r.Chain, describe(c))
	}
	leaf := certs[0]
	r.LeafPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	judge(&r, certs, own, labels, known, sys)
	return r, true
}

func handshake(addr, sni string, timeout time.Duration) (tls.ConnectionState, error) {
	d := &net.Dialer{Timeout: timeout * 3}
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: sni, MinVersion: tls.VersionTLS10} //nolint:gosec // we beoordelen het certificaat zelf
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

func shortNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "verbinding geweigerd"
	case strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline exceeded"):
		return "geen antwoord (time-out)"
	case strings.Contains(s, "no such host"):
		return "naam niet gevonden in DNS"
	case strings.Contains(s, "first record does not look like a TLS handshake"):
		return "de dienst praat geen TLS (gewoon HTTP?)"
	case strings.Contains(s, "EOF") || strings.Contains(s, "connection reset"):
		return "verbinding verbroken tijdens de TLS-handshake"
	}
	if i := strings.LastIndex(s, ": "); i >= 0 && i < len(s)-2 {
		return s[i+2:]
	}
	return s
}

func describe(c *x509.Certificate) scanCert {
	sum := sha256.Sum256(c.Raw)
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	key := "?"
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		key = "ECDSA " + k.Curve.Params().Name
	default:
		key = c.PublicKeyAlgorithm.String()
	}
	return scanCert{
		Subject: c.Subject.String(), CN: c.Subject.CommonName, Issuer: c.Issuer.String(), IssuerCN: firstNonEmpty(c.Issuer.CommonName, strings.Join(c.Issuer.Organization, " ")),
		Serial: strings.ToLower(c.SerialNumber.Text(16)), NotBefore: c.NotBefore.Unix(), NotAfter: c.NotAfter.Unix(),
		SHA256: hex.EncodeToString(sum[:]), Names: names, IsCA: c.IsCA,
		SelfSigned: c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil,
		Key:        key, SigAlg: c.SignatureAlgorithm.String(),
	}
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// judge bepaalt of de keten vertrouwd is, los van de verloopdatum (die apart wordt gemeld).
func judge(r *scanResult, certs []*x509.Certificate, own *x509.CertPool, labels map[string]string, known []*x509.Certificate, sys *x509.CertPool) {
	leaf := certs[0]
	now := time.Now()
	at := now
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	} else if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Minute)
	}
	sent := x509.NewCertPool()
	for _, c := range certs[1:] {
		sent.AddCert(c)
	}
	verify := func(roots, inter *x509.CertPool) ([][]*x509.Certificate, error) {
		return leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	}
	var firstErr error
	if chains, err := verify(own, sent); err == nil {
		r.Trust = "rzpki"
		r.TrustedBy = labels[string(chains[0][len(chains[0])-1].Raw)]
	} else if _, err2 := verify(sys, sent); err2 == nil {
		r.Trust = "public"
		r.TrustedBy = "publieke CA"
	} else {
		firstErr = err
		withKnown := x509.NewCertPool()
		for _, c := range certs[1:] {
			withKnown.AddCert(c)
		}
		for _, c := range known {
			withKnown.AddCert(c)
		}
		if chains, err3 := verify(own, withKnown); err3 == nil {
			r.Trust = "incomplete"
			r.TrustedBy = labels[string(chains[0][len(chains[0])-1].Raw)]
			r.Problems = append(r.Problems, "Keten onvolledig: de server stuurt de intermediate niet mee. Installeer de fullchain in plaats van alleen het certificaat.")
		} else if len(certs) == 1 && leaf.Subject.String() == leaf.Issuer.String() && leaf.CheckSignatureFrom(leaf) == nil {
			r.Trust = "selfsigned"
			r.Problems = append(r.Problems, "Zelfondertekend certificaat (standaardcertificaat van het apparaat?).")
		} else {
			r.Trust = "untrusted"
			var ua x509.UnknownAuthorityError
			if errors.As(firstErr, &ua) {
				r.TrustError = "uitgegeven door een onbekende CA (" + firstNonEmpty(leaf.Issuer.CommonName, leaf.Issuer.String()) + ")"
			} else {
				r.TrustError = firstErr.Error()
			}
			r.Problems = append(r.Problems, "Niet vertrouwd: "+r.TrustError+".")
		}
	}
	if now.After(leaf.NotAfter) {
		r.Problems = append(r.Problems, "Verlopen op "+leaf.NotAfter.Format("2006-01-02")+".")
	} else if now.Before(leaf.NotBefore) {
		r.Problems = append(r.Problems, "Nog niet geldig (pas vanaf "+leaf.NotBefore.Format("2006-01-02")+").")
	}
	for i, c := range certs[1:] {
		if now.After(c.NotAfter) {
			r.Problems = append(r.Problems, "Certificaat "+strconv.Itoa(i+2)+" in de keten ("+c.Subject.CommonName+") is verlopen.")
		}
	}
	// volgorde: het tweede certificaat hoort de uitgever van het eerste te zijn; elk volgend certificaat
	// moet bij een eerder certificaat horen (twee intermediates met dezelfde naam, zoals tijdens een rootwissel, mag)
	if len(certs) > 1 && certs[0].CheckSignatureFrom(certs[1]) != nil {
		r.Problems = append(r.Problems, "Keten in verkeerde volgorde: het tweede certificaat is niet de uitgever van het servercertificaat.")
	}
	for i := 1; i < len(certs); i++ {
		used := false
		for j := 0; j < i; j++ {
			if certs[j].Issuer.String() == certs[i].Subject.String() {
				used = true
				break
			}
		}
		if !used {
			r.Problems = append(r.Problems, "De keten bevat een certificaat dat er niet bij hoort ("+firstNonEmpty(certs[i].Subject.CommonName, certs[i].Subject.String())+").")
		}
	}
	// naam
	switch {
	case r.Name != "" && leaf.VerifyHostname(r.Name) == nil:
		r.NameOK = true
	case r.IP != "" && leaf.VerifyHostname(r.IP) == nil:
		r.NameOK = true
	}
	if !r.NameOK && r.Trust != "selfsigned" {
		n := firstNonEmpty(r.Name, r.IP)
		r.Problems = append(r.Problems, "De naam "+n+" staat niet in het certificaat (browsers geven een waarschuwing).")
	}
	if k, ok := leaf.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
		r.Problems = append(r.Problems, "Zwakke sleutel (RSA "+strconv.Itoa(k.N.BitLen())+").")
	}
	if leaf.SignatureAlgorithm == x509.SHA1WithRSA || leaf.SignatureAlgorithm == x509.MD5WithRSA {
		r.Problems = append(r.Problems, "Verouderde handtekening ("+leaf.SignatureAlgorithm.String()+").")
	}
	if r.Version == "TLS 1.0" || r.Version == "TLS 1.1" {
		r.Problems = append(r.Problems, "Verouderde TLS-versie ("+r.Version+").")
	}
}

func parsePEMs(s string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
}
