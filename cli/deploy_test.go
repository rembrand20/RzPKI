package main

import (
	"strings"
	"testing"
)

var files = containerFiles{Key: "/config/rzpki/x.key", Cert: "/config/rzpki/x.crt", Chain: "/config/rzpki/x.chain.pem",
	Full: "/config/rzpki/x.fullchain.pem", PFX: "/config/rzpki/x.pfx"}

func TestSabnzbd(t *testing.T) {
	in := "__version__ = 19\n[misc]\nhost = ::\nport = 8080\nhttps_port = \"\"\nhttps_cert = server.cert\nenable_https = 0\n# opmerking\n\n[servers]\n[[news]]\nname = x\n"
	out, port, err := applySabnzbd(in, &deployment{}, files)
	if err != nil || port != 9090 {
		t.Fatal(err, port)
	}
	for _, want := range []string{"enable_https = 1\n", "https_port = 9090\n", "https_cert = /config/rzpki/x.fullchain.pem\n",
		"https_key = /config/rzpki/x.key\n", "https_chain = \"\"\n", "# opmerking\n", "[servers]\n[[news]]\nname = x\n", "port = 8080\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("mist %q in\n%s", want, out)
		}
	}
	// nieuwe sleutels binnen [misc], vóór de lege regel en [servers]
	if strings.Index(out, "https_key") > strings.Index(out, "[servers]") {
		t.Error("https_key buiten [misc]")
	}
	again, _, _ := applySabnzbd(out, &deployment{}, files)
	if again != out {
		t.Error("niet idempotent")
	}
	// bestaande https-poort blijft
	out2, port2, _ := applySabnzbd(strings.Replace(in, `https_port = ""`, "https_port = 9443", 1), &deployment{}, files)
	if port2 != 9443 || !strings.Contains(out2, "https_port = 9443") {
		t.Error("bestaande poort overschreven", port2)
	}
}

func TestServarr(t *testing.T) {
	in := "<Config>\n  <BindAddress>*</BindAddress>\n  <Port>8989</Port>\n  <SslPort>9898</SslPort>\n  <EnableSsl>False</EnableSsl>\n  <SslCertPath></SslCertPath>\n  <SslCertPassword />\n</Config>\n"
	d := &deployment{PfxPass: "a<b&c"}
	out, port, err := profiles["sonarr"].apply(in, d, files)
	if err != nil || port != 9898 {
		t.Fatal(err, port)
	}
	for _, want := range []string{"<EnableSsl>True</EnableSsl>", "<SslCertPath>/config/rzpki/x.pfx</SslCertPath>",
		"<SslCertPassword>a&lt;b&amp;c</SslCertPassword>", "<Port>8989</Port>"} {
		if !strings.Contains(out, want) {
			t.Errorf("mist %q in\n%s", want, out)
		}
	}
	if v, _ := xmlGet(out, "SslCertPassword"); v != "a<b&c" {
		t.Error("unescape", v)
	}
	// minimale config zonder SSL-velden (Prowlarr): toevoegen met dezelfde inspringing
	out, port, _ = profiles["prowlarr"].apply("<Config>\n  <Port>9696</Port>\n</Config>\n", d, files)
	if port != 6969 || !strings.Contains(out, "  <SslPort>6969</SslPort>\n") || !strings.HasSuffix(out, "</Config>\n") {
		t.Errorf("toevoegen: %d\n%s", port, out)
	}
	if _, _, err := profiles["radarr"].apply("", d, files); err == nil {
		t.Error("lege config moet fout geven")
	}
}

func TestQbittorrentNzbgetTautulliJellyfin(t *testing.T) {
	q := "[BitTorrent]\nSession\\Port=6881\n\n[Preferences]\nWebUI\\Port=8085\nWebUI\\HTTPS\\Enabled=false\n"
	out, port, _ := profiles["qbittorrent"].apply(q, &deployment{}, files)
	if port != 8085 || !strings.Contains(out, "WebUI\\HTTPS\\Enabled=true\nWebUI\\HTTPS\\CertificatePath=/config/rzpki/x.fullchain.pem\n") {
		t.Errorf("qbittorrent %d\n%s", port, out)
	}
	out, _, _ = profiles["qbittorrent"].apply("[BitTorrent]\nx=1\n", &deployment{}, files)
	if !strings.Contains(out, "\n[Preferences]\nWebUI\\HTTPS\\Enabled=true") {
		t.Errorf("sectie toevoegen\n%s", out)
	}
	n := "# NZBGet\nControlPort=6789\nSecureControl=no\nSecurePort=6791\nSecureCert=\nSecureKey=\n"
	out, port, _ = profiles["nzbget"].apply(n, &deployment{}, files)
	if port != 6791 || !strings.Contains(out, "SecureControl=yes\nSecurePort=6791\nSecureCert=/config/rzpki/x.fullchain.pem\nSecureKey=/config/rzpki/x.key\n") {
		t.Errorf("nzbget\n%s", out)
	}
	ta := "[General]\nhttp_port = 8181\nenable_https = 0\n[Monitoring]\nx = 1\n"
	out, port, _ = profiles["tautulli"].apply(ta, &deployment{}, files)
	if port != 8181 || !strings.Contains(out, "https_cert_chain = /config/rzpki/x.chain.pem") || strings.Index(out, "https_key") > strings.Index(out, "[Monitoring]") {
		t.Errorf("tautulli\n%s", out)
	}
	j := "<?xml version=\"1.0\"?>\n<NetworkConfiguration xmlns:xsi=\"x\">\n  <EnableHttps>false</EnableHttps>\n  <InternalHttpsPort>8920</InternalHttpsPort>\n  <CertificatePath />\n</NetworkConfiguration>"
	out, port, _ = profiles["jellyfin"].apply(j, &deployment{PfxPass: "p"}, files)
	if port != 8920 || !strings.Contains(out, "<CertificatePath>/config/rzpki/x.pfx</CertificatePath>") || !strings.Contains(out, "  <CertificatePassword>p</CertificatePassword>\n</NetworkConfiguration>") {
		t.Errorf("jellyfin\n%s", out)
	}
}

func TestGuessProfile(t *testing.T) {
	for img, want := range map[string]string{
		"lscr.io/linuxserver/sonarr:latest": "sonarr", "ghcr.io/hotio/radarr:release": "radarr",
		"docker.io/linuxserver/sabnzbd": "sabnzbd", "lscr.io/linuxserver/qbittorrent:4.6": "qbittorrent",
		"jellyfin/jellyfin": "jellyfin", "nginx:latest": "", "ghcr.io/hotio/prowlarr@sha256:abc": "prowlarr",
	} {
		if g := guessProfile(img); g != want {
			t.Errorf("%s: %q, verwacht %q", img, g, want)
		}
	}
}
