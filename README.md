# Rz//PKI — eigen interne PKI met portal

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
   Daarna krijg je **eenmalig** de post-quantum vault-sleutel (`rzpki-root-XXXXXXXX.key`) te downloaden. Bewaar die buiten de server, bijvoorbeeld in je wachtwoordkluis of op een USB-stick. Upload hem daarna ter controle; pas dan versleutelt het portal de root en zet hem uit (met voortgangsbalk).
4. Kies op dezelfde pagina **Intermediate installeren** en voer de root-passphrase in, plus de vault-sleutel. Het portal doet dan achter elkaar:
   1. sleutel en CSR maken in de CA-container
   2. root kort ontsleutelen, laten tekenen, weer versleutelen en uitzetten
   3. step-ca starten met ACME en de provisioners
   4. zichzelf een echt TLS-certificaat geven
5. Installeer het root-certificaat op je apparaten. De pagina **ACME & CLI** heeft de commando's daarvoor.

Bijwerken: `cd /opt/rzpki && sudo git pull && sudo ./install.sh --update`. Je data blijft daarbij staan.

> **Bijwerken vanaf een versie zonder vault:** de root staat dan nog onversleuteld op het volume. Kies op **PKI** de knop **Root versleutelen**, download de nieuwe sleutel en upload hem ter controle. Privésleutels die het portal eerder onversleuteld opsloeg, worden bij de update gewist; download ze vóór het bijwerken als je ze nog nodig hebt.

## Offline root: post-quantum versleuteld

- Als de root **uit** staat, bevat het `rzpki-root`-volume alleen `root.vault` (versleuteld archief) en `vault.pub` (publieke sleutel).
- De versleuteling is **hybride**: ML-KEM-1024 (FIPS 203, post-quantum) + X25519. Beide gedeelde geheimen gaan door HKDF-SHA256 naar een AES-256-GCM-sleutel. Een aanvaller moet dus **beide** breken.
- De **privé vault-sleutel** wordt niet op de server opgeslagen. Je krijgt hem eenmalig als download.
- Bij **Aanzetten** upload of plak je de sleutel. De root wordt dan uitgepakt in een `tmpfs` (alleen RAM) in de container.
- Bij **Uitzetten** wordt de root opnieuw versleuteld (daarvoor is alleen de publieke sleutel nodig). Het archief wordt gecontroleerd, daarna stopt de container en verdwijnt het RAM.
- Voor tekenen (intermediate) en de root-CRL heb je de vault-sleutel nodig als de root uit staat. De root gaat dan kort aan en daarna weer dicht.
- **Sleutel vervangen** (als de root aan staat) maakt een nieuw sleutelpaar. De oude sleutel werkt niet meer zodra je de nieuwe hebt gecontroleerd.
- Een **nieuwe root** krijgt altijd een nieuwe sleutel.
- De root-**passphrase** blijft daarnaast gewoon bestaan: twee losse factoren.

## Sleutelkluis: privésleutels uit het portal

Kies je bij een aanvraag **Sleutel laten maken door portal**, dan gaat de privésleutel direct versleuteld de
**sleutelkluis** in. Je kunt hem daarna zo vaak downloaden als nodig: los, of samen met het certificaat.

- **Per sleutel een eigen sleutel** (XSalsa20-Poly1305). Die zit achter twee sloten:
  1. **jij**, met je **accountwachtwoord**: een persoonlijk X25519-sleutelpaar, waarvan het geheime deel met Argon2id onder je wachtwoord staat;
  2. **de beheerder**, met de aparte **kluissleutel** (ML-KEM-1024 + X25519, net als de root). Die staat niet op de server.
- Bij een download wordt alleen **in het geheugen** ontsleuteld. Het versleutelde bestand blijft ongewijzigd; onversleuteld komt de sleutel nooit op schijf.
- **Wie**: alleen de aanvrager (met zijn wachtwoord) en een beheerder (met de kluissleutel). Goedkeurders niet. Max. 5 foute pogingen per 15 minuten.
- **Formaten**: met de schuifjes kies je wat (certificaat, intermediate, root, privésleutel) en hoe (PEM, PFX, DER; PEM los of samengevoegd tot `fullchain.pem`). De sleutel kan als PEM (onversleuteld of PKCS#8) en/of in een PFX (AES-256/SHA-256, Windows Server 2019+). Met sleutel kies je daarvoor een eigen wachtwoord van minimaal 8 tekens.
- **Meerdere tegelijk**: in **Certificaten** vink je er meerdere aan; met "Privésleutels" aan gaan de sleutels van je eigen certificaten mee (één ZIP, een map per certificaat).
- **Opruimen**: een sleutel wordt gewist als het certificaat wordt **ingetrokken** en **30 dagen na verlopen**. De aanvrager kan hem ook zelf wissen.
- **Wachtwoord zelf wijzigen**: je sleutels gaan mee. **Wachtwoord gereset door een beheerder**: de oude sloten werken niet meer; de beheerder koppelt ze op **PKI-beheer → Sleutelkluis** opnieuw met de kluissleutel.
- **Kluissleutel instellen**: op **PKI-beheer → Sleutelkluis → Kluissleutel maken**. Je krijgt hem één keer te zien en te downloaden, en uploadt hem ter controle. Bewaar hem net als de root-sleutel buiten de server. Bestaande sleutels krijgen hun beheerdersslot bij de volgende download door de eigenaar; bij het vervangen van de kluissleutel zet je met de oude sleutel alles in één keer om.
- **Bestaande gebruikers** krijgen hun persoonlijke sleutelslot bij de eerstvolgende login met wachtwoord (of bij een nieuwe aanvraag).
- **Oude aanvragen** (van vóór de sleutelkluis) open je één keer met het downloadwachtwoord; daarna staat de sleutel in de kluis.

## Portal-certificaat

Het portal krijgt automatisch een TLS-certificaat van de eigen intermediate (vernieuwd 30 dagen voor
het verloopt). Standaard staat alleen de FQDN erin. Bij **Instellingen → Extra namen portal-certificaat**
voeg je IP-adressen en extra DNS-namen toe (bijv. `192.168.2.10, rl05`); na opslaan wordt direct een
nieuw certificaat uitgegeven. Geef de server dan een vast IP. Namen buiten de name constraints van de
intermediate worden geweigerd. Passkeys werken alleen via de FQDN.

## Tweestapsverificatie en passkeys

- **Passkey** (Face ID, Touch ID, Windows Hello, YubiKey): inloggen zonder wachtwoord. De passkey is zelf al
  twee factoren (apparaat + vingerafdruk/pincode) en is niet te phishen. Werkt alleen via `https://<fqdn>`;
  na het wijzigen van de FQDN werken bestaande passkeys niet meer.
- **Authenticator-app** (TOTP): na het wachtwoord een code van 6 cijfers. QR-code wordt in het portal zelf
  gemaakt. Het geheim staat versleuteld in de database (sleutel `mfa.key` in het portal-volume).
- **Herstelcodes**: 10 eenmalige codes, maar één keer getoond.
- Standaard **verplicht voor beheerders** (Instellingen → Inloggen; ook voor iedereen in te stellen).
  Telefoon kwijt? Een beheerder kan bij Gebruikers de 2FA van iemand wissen.
- API-tokens (CLI, ACME, scripts) werken los van 2FA. Klopt de klok van de server niet, dan werken
  app-codes niet: Rocky regelt dat met `chronyd`.

## Certificaten krijgen

| Manier | Voor | Goedkeuring |
|---|---|---|
| **ACME** `https://<fqdn>:9000/acme/acme/directory` | certbot, acme.sh, Proxmox, Caddy, Traefik | automatisch (http-01, dns-01, tls-alpn-01) |
| **Portal** → Aanvragen | kies een **template**; sleutel door portal of eigen CSR | via **Pending**, of automatisch als het template dat zegt |
| **`rzpki` CLI / API** | servers (Linux/Windows), scripts; `--template` | via Pending, automatisch volgens het template, of met een *auto-approve* token (alleen beheerder) |

### Certificaattemplates

Elk certificaat komt uit een **template** (Beheer → **Templates**). Je kunt ze aanmaken, aanpassen, kopiëren en uitzetten.
Zes starttemplates staan klaar: **Webserver**, **Machine**, **Gebruiker / client**, **Code signing**, **E-mail (S/MIME)**
en **Home Assistant / IoT**.

Een template bepaalt:

- **wie** het mag gebruiken: per rol, met uitzonderingen per gebruiker (ook toestaan / uitsluiten), en of het **automatisch** wordt uitgegeven;
- **geldigheid**: standaard en maximum in dagen (de aanvrager mag korter kiezen), en wanneer het dashboard waarschuwt;
- **doel** (Extended Key Usage): server, client, code signing, S/MIME, tijdstempel. Key Usage gaat automatisch goed;
- **naam en SAN's**: welke SAN-typen mogen of verplicht zijn, CN automatisch als SAN, wildcards, een **domeinbeperking** (aan/uit) en vaste onderwerpvelden (O, OU, C, L, ST);
- **sleutel**: toegestane sleuteltypen en standaard, wie de sleutel maakt (portal, eigen CSR of allebei) en **exporteerbaar**: in de sleutelkluis (herhaald te downloaden), **eenmalig** (daarna van de server gewist) of **niet op de server** (alleen eigen CSR/CLI);
- **Windows niet-exporteerbaar**: het portal toont bij de download het `Import-PfxCertificate`-commando zonder `-Exportable`; de CLI maakt de sleutel met `certreq` als niet-exporteerbaar;
- **AIA** (standaard aan): het adres van de intermediate in het certificaat, zodat Windows, macOS en browsers hem zelf ophalen als een server hem niet meestuurt;
- de **standaardstand van de downloadschuifjes**.

Wijzigingen gelden voor nieuwe aanvragen. Na een update werkt het portal de CA eenmalig bij (één extra provisioner;
step-ca herstart een paar seconden). Dat gebeurt automatisch bij de eerste goedkeuring, of via **Templates → Nu bijwerken**.
Lukt het niet, dan zet de agent de oude configuratie terug. ACME gebruikt geen template maar de ACME-geldigheid uit Instellingen.

### CLI

Je downloadt de CLI in het portal onder **ACME & CLI → Downloads**. Maak een API-token aan onder **API-tokens**.

```bash
# Linux
sudo rzpki config --server https://pki.thuis.example.nl --token rzp_...   # bevestigt de root-fingerprint
sudo rzpki trust
sudo rzpki templates                                                     # welke templates mag ik gebruiken
sudo rzpki request --template web --cn nas.thuis.example.nl --san nas.thuis.example.nl,192.168.2.10 --out /etc/ssl/nas --wait
```

```powershell
# Windows (PowerShell als administrator) — sleutel komt direct in Cert:\LocalMachine\My
rzpki.exe config --server https://pki.thuis.example.nl --token rzp_...
rzpki.exe trust
rzpki.exe request --template machine --cn iis01.thuis.example.nl --store --wait
rzpki.exe request --template code --cn "Rehman Code Signing" --san rehman@example.nl --store --user --wait
```

Exitcodes: `0` = uitgegeven, `2` = nog pending (later ophalen met `rzpki fetch <id>`), `1` = fout.

### Code signing (PowerShell)

Je vraagt dit aan met het template *Code signing* (portal of CLI). Daarna:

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

- **Root "logisch offline".** De root-container heeft `Network=none`, een read-only rootfs en staat standaard uit. Uit staat de root alleen post-quantum versleuteld op schijf; de vault-sleutel staat niet op de server. De root-sleutel is daarnaast AES-256-versleuteld met jouw passphrase. Terwijl de root **aan** staat, staat hij ontsleuteld in RAM op dezelfde host als het online portal: zet hem dus alleen aan als je hem nodig hebt.
- **De agent** voert alleen vaste acties uit. Er is geen "voer willekeurig commando uit", en hij is alleen bereikbaar via een socket in de home-map van `rzpki` (0700) die in de portal-container gemount is. De portal-container draait met `SecurityLabelDisable` (SELinux-label uit), zodat hij die host-socket kan gebruiken.
- **De intermediate-sleutel** staat onversleuteld in het `rzpki-ca`-volume. Zo kan step-ca zonder interactie herstarten.
- **Privésleutels die het portal maakt** staan alleen versleuteld in de sleutelkluis op het portal-volume (zie hierboven). Wie de server overneemt terwijl jij een sleutel downloadt, kan die sleutel zien: ontsleutelen gebeurt op de server, in het geheugen. Wie het veiligst wil werken, gebruikt een eigen CSR of de CLI: dan komt de sleutel nooit op de server.
- **API-tokens** worden alleen als SHA-256-hash opgeslagen.
- **Gebruikerswachtwoorden** worden gehasht met bcrypt/argon2 (PHP `password_hash`).

## Onderhoud

- **Root-CRL**: deze is standaard 180 dagen geldig. Het dashboard waarschuwt 30 dagen van tevoren. Vernieuwen gaat via **PKI → Root-CRL vernieuwen** met de passphrase (en de vault-sleutel als de root uit staat).
- **Backup**: `sudo /opt/rzpki/deploy/rzpki-backup.sh /mnt/backup`. Dit maakt een backup van de volumes, een MariaDB-dump en de config. De root zit er alleen versleuteld in; bewaar de vault-sleutel apart van de backup. De intermediate-sleutel staat er wel onversleuteld in, dus versleutel de backup en bewaar hem buiten de VM, bijvoorbeeld op TrueNAS.
- **Logs**: via **PKI → logs** in het portal, of op de host met `sudo -iu rzpki` en dan `podman logs rzpki-ca` of `journalctl --user -u rzpki-agent`.

## Ontwikkelen en testen

De agent heeft een ontwikkel-build zonder Podman en systemd: `go build -tags dev`. Die draait `rzpki-root`, `rzpki-vault` en step-ca als lokale processen; de mappen geef je op met `RZPKI_DEV`, `RZPKI_DEV_BIN` en `RZPKI_DEV_DB`. De productie-binary bevat deze code niet. Daarmee is de volledige flow end-to-end getest tegen de echte step-ca 0.28 en MariaDB:

- root installeren (inclusief foute passphrase)
- vault: sleutel downloaden en controleren, uit- en aanzetten met voortgangsbalk, foute of gemanipuleerde sleutel geweigerd, sleutel vervangen, migratie van een onversleutelde root
- sleutelkluis: herhaald downloaden als PFX en PEM-zip, fout wachtwoord, beheerder met kluissleutel, oude aanvraag omzetten, wachtwoord wijzigen/resetten en opnieuw koppelen, wissen bij intrekken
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
- `install.sh`, de Quadlets en de agent in combinatie met echte Podman (o.a. de `tmpfs` van de root en de multi-stage image-build)
- de Windows `certreq`-route van de CLI

Meld problemen gerust.

## Structuur

```
install.sh                 installatie op de host
agent/                     rzpki-agent (Go, alleen stdlib)
cli/                       rzpki CLI (Go, alleen stdlib)
containers/root/           root CA-image (Rocky minimal + OpenSSL + rzpki-root + rzpki-vault)
containers/root/vault/     rzpki-vault: ML-KEM-1024 + X25519 versleuteling van de root (Go)
containers/portal/         portal-image (PHP 8.3 + Apache)
deploy/                    Quadlets, agent-service, backup-script
```
