# RzPKI — eigen interne PKI met portal

Een complete interne PKI voor thuis of een lab, op **Rocky Linux** met **rootless Podman**:

- **Offline root CA**: een container zonder netwerk die standaard uit staat en vanuit het portal aan of uit gaat
- **Intermediate CA**: [step-ca](https://smallstep.com/docs/step-ca/) met **ACME**, MariaDB-opslag en CRL
- **Portal** (PHP 8.3): uitgegeven certificaten, pending aanvragen met goedkeuren/afwijzen, eigen aanvragen (web met SAN, client, code signing), PFX-export, intrekken, RPM-signing met GPG, gebruikers en rollen, audit-log
- **`rzpki` CLI** (Go) voor Linux en Windows: certificaten aanvragen vanaf een server, op Windows via `certreq` direct in de certificaatstore

```
 Rocky Linux VM (gebruiker 'rzpki', rootless Podman)
 ┌────────────────────────────────────────────────────────────────────┐
 │  rzpki-agent (host, Go)  ◄── unix-socket ──┐                       │
 │     │ start/stop/exec (vaste acties)        │                       │
 │     ▼                                       │                       │
 │  ┌────────────┐  ┌─────────────┐  ┌────────┴─────┐  ┌───────────┐  │
 │  │ rzpki-root │  │  rzpki-ca   │  │ rzpki-portal │  │ rzpki-db  │  │
 │  │ OpenSSL    │  │  step-ca    │◄─┤ PHP + Apache │─►│ MariaDB   │  │
 │  │ netwerk:   │  │  :9000 ACME │─►│ :80 / :443   │  │           │  │
 │  │ GEEN, uit  │  └─────────────┘  └──────────────┘  └───────────┘  │
 │  └────────────┘   (vanuit portal)    (install.sh)     (install.sh) │
 └────────────────────────────────────────────────────────────────────┘
```

## Installatie

**Vereisten:** Rocky Linux 9 of 10 (minimaal: 2 vCPU, 2–4 GB RAM, 20 GB disk), internettoegang tijdens de installatie, en een DNS-naam voor de server (bijv. een rewrite in AdGuard: `pki.thuis.example.nl` → IP van de VM).

```bash
sudo dnf -y install git
sudo git clone https://github.com/rembrand20/RzPKI /opt/rzpki
cd /opt/rzpki
sudo ./install.sh
```

Het script doet het volgende:
- maakt gebruiker `rzpki` aan, met linger en subuids
- staat rootless containers toe op poort 80/443
- opent de firewall voor 80, 443 en 9000
- genereert databasewachtwoorden in `~rzpki/.config/rzpki/`
- bouwt de agent, de CLI-binaries en de images
- start **MariaDB** en het **portal**

Daarna verder in de browser:

1. Open `https://<ip>/`. Je krijgt eenmalig een waarschuwing voor het tijdelijke self-signed certificaat. Maak het **beheerdersaccount** aan.
2. Ga naar **Instellingen** en vul de FQDN, organisatie, namen, sleuteltypes en geldigheidsduur in.
3. Ga naar **PKI** en kies **Root CA installeren**. Kies een sterke passphrase (minimaal 12 tekens). Deze wordt **nergens opgeslagen**; zonder passphrase kun je niets meer met de root.
4. Kies op dezelfde pagina **Intermediate installeren** en voer de root-passphrase in. Het portal doet dan achter elkaar:
   1. sleutel en CSR maken in de CA-container
   2. root kort aanzetten, laten tekenen en weer uitzetten
   3. step-ca starten met ACME en de provisioners
   4. zichzelf een echt TLS-certificaat geven
5. Installeer het root-certificaat op je apparaten. De pagina **ACME & CLI** heeft de commando's daarvoor.

Bijwerken: `cd /opt/rzpki && sudo git pull && sudo ./install.sh --update`. Je data blijft daarbij staan.

## Certificaten krijgen

| Manier | Voor | Goedkeuring |
|---|---|---|
| **ACME** `https://<fqdn>:9000/acme/acme/directory` | certbot, acme.sh, Proxmox, Caddy, Traefik | automatisch (http-01, dns-01, tls-alpn-01) |
| **Portal** → Aanvragen | web (SAN), client, code signing; sleutel door portal of eigen CSR | via **Pending** |
| **`rzpki` CLI / API** | servers (Linux/Windows), scripts | via Pending, of automatisch met een *auto-approve* token (alleen beheerder) |

### CLI

Je downloadt de CLI in het portal onder **ACME & CLI → Downloads**. Maak een API-token aan onder **API-tokens**.

```bash
# Linux
sudo rzpki config --server https://pki.thuis.example.nl --token rzp_...   # bevestigt de root-fingerprint
sudo rzpki trust
sudo rzpki request --type web --cn nas.thuis.example.nl --san nas.thuis.example.nl,192.168.2.10 --out /etc/ssl/nas --wait
```

```powershell
# Windows (PowerShell als administrator) — sleutel komt direct in Cert:\LocalMachine\My
rzpki.exe config --server https://pki.thuis.example.nl --token rzp_...
rzpki.exe trust
rzpki.exe request --type web --cn iis01.thuis.example.nl --store --wait
rzpki.exe request --type code --cn "Rehman Code Signing" --san rehman@example.nl --store --user --wait
```

Exitcodes: `0` = uitgegeven, `2` = nog pending (later ophalen met `rzpki fetch <id>`), `1` = fout.

### Code signing (PowerShell)

Je vraagt dit aan als type *Code signing* (portal of CLI). Daarna:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
Set-AuthenticodeSignature .\script.ps1 -Certificate $cert -TimestampServer http://timestamp.digicert.com
```

Op clients met de policy `AllSigned` moet de root in *Trusted Root* staan en het signing-cert in *Trusted Publishers*.

### RPM-signing

RPM's worden met **OpenPGP** ondertekend, niet met X.509. In het portal onder **RPM-signing** kun je:
- een GPG-sleutel maken (RSA 4096)
- een `.rpm` uploaden, die je ondertekend terugkrijgt
- de publieke sleutel downloaden voor `rpm --import`

## Rollen

| Rol | Kan |
|---|---|
| Aanvrager | certificaten aanvragen, eigen aanvragen en sleutels, alle certificaten bekijken |
| Goedkeurder | daarnaast goedkeuren, afwijzen, intrekken en RPM's ondertekenen |
| Beheerder | alles, inclusief PKI-installatie, instellingen, gebruikers en audit-log |

Het vier-ogenprincipe (niet je eigen aanvraag goedkeuren) zet je aan of uit onder **Instellingen**.

## Beveiliging, eerlijk beschreven

- **Root "logisch offline".** De root-container heeft `Network=none`, een read-only rootfs en staat standaard uit. De sleutel is AES-256-versleuteld met jouw passphrase, die alleen tijdens een actie via stdin de container in gaat. De sleutel staat wel op dezelfde host als het online portal, en dat is zwakker dan een fysiek gescheiden root. Extra encryptie (bijv. LUKS of een aparte disk voor het root-volume) staat als vervolgstap gepland.
- **De agent** voert alleen vaste acties uit. Er is geen "voer willekeurig commando uit", en hij is alleen bereikbaar via een socket in de home-map van `rzpki` (0700) die in de portal-container gemount is. De portal-container draait met `SecurityLabelDisable` (SELinux-label uit), zodat hij die host-socket kan gebruiken.
- **De intermediate-sleutel** staat onversleuteld in het `rzpki-ca`-volume. Zo kan step-ca zonder interactie herstarten.
- **Privésleutels die het portal maakt** staan op het portal-volume tot je ze verwijdert. Er is een knop om dat te doen na het downloaden. Wie het veiligst wil werken, gebruikt een eigen CSR of de CLI: dan verlaat de sleutel de server nooit.
- **API-tokens** worden alleen als SHA-256-hash opgeslagen.
- **Gebruikerswachtwoorden** worden gehasht met bcrypt/argon2 (PHP `password_hash`).

## Onderhoud

- **Root-CRL**: deze is standaard 180 dagen geldig. Het dashboard waarschuwt 30 dagen van tevoren. Vernieuwen gaat via **PKI → Root-CRL vernieuwen** met de passphrase.
- **Backup**: `sudo /opt/rzpki/deploy/rzpki-backup.sh /mnt/backup`. Dit maakt een backup van de volumes, een MariaDB-dump en de config. De backup bevat sleutels, dus versleutel hem en bewaar hem buiten de VM, bijvoorbeeld op TrueNAS.
- **Logs**: via **PKI → logs** in het portal, of op de host met `sudo -iu rzpki` en dan `podman logs rzpki-ca` of `journalctl --user -u rzpki-agent`.

## Ontwikkelen en testen

`dev/fake-agent.py` spreekt hetzelfde protocol als de agent, maar draait het root-script en step-ca lokaal, zonder Podman. Daarmee is de volledige flow end-to-end getest tegen de echte step-ca 0.28 en MariaDB:

- root installeren (inclusief foute passphrase)
- intermediate installeren
- webcertificaat met SAN en PFX
- code signing
- SAN-mismatch geweigerd
- afwijzen en intrekken, met de CRL
- ACME (http-01)
- API-tokens en de CLI
- RPM-signing (`rpm -K` OK)
- rollen en rechten

**Nog niet getest op een echte Rocky-host:**
- `install.sh`, de Quadlets en de agent in combinatie met echte Podman
- de Windows `certreq`-route van de CLI

Meld problemen gerust.

## Structuur

```
install.sh                 installatie op de host
agent/                     rzpki-agent (Go, alleen stdlib)
cli/                       rzpki CLI (Go, alleen stdlib)
containers/root/           root CA-image (Rocky minimal + OpenSSL + rzpki-root)
containers/portal/         portal-image (PHP 8.3 + Apache)
deploy/                    Quadlets, agent-service, backup-script
dev/fake-agent.py          test-agent zonder Podman
```
