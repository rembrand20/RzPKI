package main

// Profielen voor 'rzpki deploy': welke bestanden een app wil, waar zijn config staat
// en welke instellingen er voor HTTPS gezet moeten worden.

import (
	"fmt"
	"strconv"
	"strings"
)

// containerFiles: de paden zoals de app ze (in de container) ziet.
type containerFiles struct {
	Key, Cert, Chain, Full, PFX string
}

type profile struct {
	Name     string
	Title    string
	Format   string // pem | pfx
	Config   string // bestandsnaam van de appconfig (wordt in de configmap gezocht)
	Port     int    // standaard HTTPS-poort in de container (0 = zelfde poort als HTTP)
	SamePort bool   // HTTPS vervangt HTTP op dezelfde poort
	NoTLS    string // app heeft geen eigen HTTPS: uitleg
	Note     string
	// apply past de appconfig aan; geeft de nieuwe inhoud en de HTTPS-poort in de container terug.
	apply func(content string, d *deployment, f containerFiles) (string, int, error)
}

var profileOrder = []string{"sabnzbd", "sonarr", "radarr", "lidarr", "readarr", "prowlarr", "whisparr",
	"qbittorrent", "nzbget", "jellyfin", "tautulli", "bazarr", "overseerr", "jellyseerr", "pem", "pfx"}

var profiles = map[string]*profile{
	"sabnzbd": {Name: "sabnzbd", Title: "SABnzbd", Format: "pem", Config: "sabnzbd.ini", Port: 9090,
		Note:  "HTTP blijft op 8080 (voor Sonarr/Radarr), HTTPS komt op de https-poort (standaard 9090): publiceer die poort.",
		apply: applySabnzbd},
	"sonarr":   servarr("sonarr", "Sonarr", 9898),
	"radarr":   servarr("radarr", "Radarr", 9898),
	"lidarr":   servarr("lidarr", "Lidarr", 6868),
	"readarr":  servarr("readarr", "Readarr", 6868),
	"prowlarr": servarr("prowlarr", "Prowlarr", 6969),
	"whisparr": servarr("whisparr", "Whisparr", 9898),
	"qbittorrent": {Name: "qbittorrent", Title: "qBittorrent", Format: "pem", Config: "qBittorrent.conf", SamePort: true,
		Note: "Let op: HTTPS vervangt HTTP op dezelfde poort. Zet daarna in Sonarr/Radarr bij de download client 'Use SSL' aan.",
		apply: func(c string, d *deployment, f containerFiles) (string, int, error) {
			port := 8080
			if v, ok := iniGet(c, "Preferences", `WebUI\Port`); ok {
				if p, err := strconv.Atoi(v); err == nil && p > 0 {
					port = p
				}
			}
			keys := []string{`WebUI\HTTPS\Enabled`, `WebUI\HTTPS\CertificatePath`, `WebUI\HTTPS\KeyPath`}
			out, _ := iniSet(c, "Preferences", keys, map[string]string{keys[0]: "true", keys[1]: f.Full, keys[2]: f.Key})
			return out, port, nil
		}},
	"nzbget": {Name: "nzbget", Title: "NZBGet", Format: "pem", Config: "nzbget.conf", Port: 6791,
		Note: "HTTP blijft op 6789, HTTPS komt op SecurePort (standaard 6791): publiceer die poort.",
		apply: func(c string, d *deployment, f containerFiles) (string, int, error) {
			port := portOr(c, "", "SecurePort", d.HTTPSPort, 6791, iniGet)
			keys := []string{"SecureControl", "SecurePort", "SecureCert", "SecureKey"}
			out, _ := iniSet(c, "", keys, map[string]string{"SecureControl": "yes", "SecurePort": strconv.Itoa(port),
				"SecureCert": f.Full, "SecureKey": f.Key})
			return out, port, nil
		}},
	"jellyfin": {Name: "jellyfin", Title: "Jellyfin", Format: "pfx", Config: "network.xml", Port: 8920,
		Note: "HTTP blijft op 8096, HTTPS komt op 8920: publiceer die poort.",
		apply: func(c string, d *deployment, f containerFiles) (string, int, error) {
			port := d.HTTPSPort
			if port == 0 {
				port = 8920
				for _, tag := range []string{"InternalHttpsPort", "HttpsPortNumber"} {
					if v, ok := xmlGet(c, tag); ok {
						if p, err := strconv.Atoi(v); err == nil && p > 0 {
							port = p
							break
						}
					}
				}
			}
			keys := []string{"EnableHttps", "CertificatePath", "CertificatePassword"}
			out, _ := xmlSet(c, "NetworkConfiguration", keys, map[string]string{"EnableHttps": "true",
				"CertificatePath": f.PFX, "CertificatePassword": d.PfxPass})
			return out, port, nil
		}},
	"tautulli": {Name: "tautulli", Title: "Tautulli", Format: "pem", Config: "config.ini", SamePort: true,
		Note: "Let op: HTTPS vervangt HTTP op dezelfde poort (8181).",
		apply: func(c string, d *deployment, f containerFiles) (string, int, error) {
			port := portOr(c, "General", "http_port", 0, 8181, iniGet)
			keys := []string{"enable_https", "https_create_cert", "https_cert", "https_cert_chain", "https_key"}
			out, _ := iniSet(c, "General", keys, map[string]string{"enable_https": "1", "https_create_cert": "0",
				"https_cert": f.Cert, "https_cert_chain": f.Chain, "https_key": f.Key})
			return out, port, nil
		}},
	"bazarr":     noTLS("bazarr", "Bazarr"),
	"overseerr":  noTLS("overseerr", "Overseerr"),
	"jellyseerr": noTLS("jellyseerr", "Jellyseerr"),
	"pem": {Name: "pem", Title: "Algemeen (PEM-bestanden)", Format: "pem",
		Note: "Alleen bestanden in --dir; herstart de container (--container) of draai --reload."},
	"pfx": {Name: "pfx", Title: "Algemeen (PFX/PKCS#12)", Format: "pfx",
		Note: "Alleen bestanden in --dir (met wachtwoord); herstart de container (--container) of draai --reload."},
}

// servarr: Sonarr, Radarr, Lidarr, Readarr, Prowlarr, Whisparr (allemaal dezelfde config.xml).
func servarr(name, title string, port int) *profile {
	return &profile{Name: name, Title: title, Format: "pfx", Config: "config.xml", Port: port,
		Note: fmt.Sprintf("HTTP blijft open voor de andere apps; HTTPS komt op de SSL-poort (standaard %d): publiceer die poort.", port),
		apply: func(c string, d *deployment, f containerFiles) (string, int, error) {
			if !strings.Contains(c, "<Config>") {
				return c, 0, fmt.Errorf("config.xml heeft geen <Config>-blok; start %s eerst één keer", title)
			}
			p := portOr(c, "", "SslPort", d.HTTPSPort, port, func(c, _, k string) (string, bool) { return xmlGet(c, k) })
			keys := []string{"EnableSsl", "SslPort", "SslCertPath", "SslCertPassword"}
			out, _ := xmlSet(c, "Config", keys, map[string]string{"EnableSsl": "True", "SslPort": strconv.Itoa(p),
				"SslCertPath": f.PFX, "SslCertPassword": d.PfxPass})
			return out, p, nil
		}}
}

func noTLS(name, title string) *profile {
	return &profile{Name: name, Title: title, NoTLS: title + " heeft geen eigen HTTPS-instelling. Zet er een reverse proxy " +
		"(Caddy, Nginx Proxy Manager, Traefik) voor en installeer het certificaat daar, bijv. met --profile pem."}
}

// portOr: gekozen poort (flag) > waarde in de config > standaard.
func portOr(c, section, key string, flagPort, def int, get func(string, string, string) (string, bool)) int {
	if flagPort > 0 {
		return flagPort
	}
	if v, ok := get(c, section, key); ok {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			return p
		}
	}
	return def
}

func applySabnzbd(c string, d *deployment, f containerFiles) (string, int, error) {
	port := d.HTTPSPort
	if port == 0 {
		port = 9090
		if v, ok := iniGet(c, "misc", "https_port"); ok && v != "" {
			if p, err := strconv.Atoi(v); err == nil && p > 0 {
				port = p
			}
		}
	}
	// https_port leeg = HTTPS vervangt HTTP op dezelfde poort; daarom altijd een eigen poort zetten.
	keys := []string{"enable_https", "https_port", "https_cert", "https_key", "https_chain"}
	out, _ := iniSet(c, "misc", keys, map[string]string{"enable_https": "1", "https_port": strconv.Itoa(port),
		"https_cert": f.Full, "https_key": f.Key, "https_chain": `""`})
	return out, port, nil
}

// guessProfile raadt het profiel uit de image-naam (lscr.io/linuxserver/sonarr:latest, ghcr.io/hotio/radarr, ...).
func guessProfile(image string) string {
	img := strings.ToLower(image)
	if i := strings.LastIndexByte(img, '/'); i >= 0 {
		img = img[i+1:]
	}
	if i := strings.IndexAny(img, ":@"); i >= 0 {
		img = img[:i]
	}
	for _, n := range profileOrder {
		if n != "pem" && n != "pfx" && strings.Contains(img, n) {
			return n
		}
	}
	return ""
}
