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

Bijwerken gaat daarna via **Beheer → Updates** in het portal (zie [Updates](#updates)). Op de opdrachtregel kan het ook: `sudo rzpki-ops update`. Je data blijft daarbij staan.

> **Eerste keer vanaf een versie zonder Updates-pagina:** doe één keer handmatig `cd /opt/rzpki && sudo git pull && sudo ./install.sh --update`. Dat installeert de helper `rzpki-ops` en de systemd-units; daarna werkt de knop in het portal.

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

### Passphrase opsplitsen (Shamir)

**PKI-beheer → Root CA → Passphrase opsplitsen**. De root-passphrase wordt verdeeld in delen: 2 van 3 (aanbevolen), 2 van 4, 3 van 4 of 3 van 5. Met het benodigde aantal delen krijg je de passphrase terug; met minder delen weet je er niets over (Shamir's secret sharing over GF(256)).

- Een deel ziet eruit als `RZPKI-SSS1-<set>-<k>-<nummer>-<data>-<controle>`. De controlecode vangt typefouten op. Delen van verschillende verdelingen worden niet gemengd.
- De delen worden één keer getoond (kopiëren of printen, elk deel op een eigen pagina). Het portal slaat de passphrase en de delen nergens op, ook niet in de sessie.
- Bij elke root-actie (CRL vernieuwen, intermediate installeren of uitrollen) kun je onder het passphrase-veld **Passphrase opgesplitst? Plak de delen** kiezen.
- Met **Delen controleren** test je of delen geldig zijn en, als je wilt, of ze dezelfde passphrase opleveren.
- Het portal kan niet zelf controleren of de passphrase klopt. Doe daarom na het maken een root-actie met de delen, bijv. Root-CRL vernieuwen.

### Root vervangen (passphrase kwijt)

De passphrase kan niet worden teruggezet: zonder passphrase kan niemand de root-sleutel nog gebruiken, ook niet met de vault-sleutel. De intermediate blijft wel gewoon werken. Wat je verliest, is het vernieuwen van de root-CRL (standaard 180 dagen geldig) en het tekenen van een nieuwe intermediate.

Kies daarom op **PKI → Passphrase kwijt? Root vervangen**. Het portal doet dan:

1. een volledige vangnet-backup (als je een [herstelsleutel](#backup-en-herstel) hebt);
2. de oude root **archiveren** in het root-volume (`archive/<tijd>`), niet wissen;
3. een **nieuwe root** maken met een nieuwe naam (standaard `… G2`) en een nieuwe passphrase;
4. de nieuwe root de **bestaande intermediate-sleutel** opnieuw laten tekenen, met hetzelfde onderwerp;
5. step-ca overzetten (een paar seconden herstart) en het portal een nieuw certificaat geven.

Daarna download en controleer je de nieuwe vault-sleutel, net als bij een nieuwe installatie.

Omdat de intermediate-sleutel dezelfde blijft, zijn **alle uitgegeven certificaten ook geldig onder de nieuwe root**. Je hoeft niets opnieuw uit te geven. Gebruikers, templates, de sleutelkluis, ACME en de intermediate-CRL blijven zoals ze zijn.

Wat je zelf doet:

- **Zet de nieuwe root op al je apparaten**, naast de oude: `/ca/root.crt` is nu de nieuwe root, de vorige staat op `/ca/root-vorige.crt`.
- Servers die zelf een keten meesturen, krijgen de nieuwe keten bij de volgende verlenging (ACME vanzelf). Downloads van bestaande certificaten bevatten al de nieuwe keten.
- De CRL van de oude root blijft op `/crl/root.crl` staan tot hij verloopt; de nieuwe root publiceert op `/crl/root-g2.crl`. Zorg dat apparaten de nieuwe root hebben voordat die oude CRL verloopt (de PKI-pagina toont de datum).
- Extra intermediates (zie hieronder) worden ook opnieuw getekend door de nieuwe root, met dezelfde sleutel en beperkingen.
- De CLI (`rzpki deploy run`, `rzpki fetch`) haalt de nieuwe root zelf op en blijft de vorige ook vertrouwen; je hoeft niets opnieuw te configureren.
- Tijdens de overgang stuurt het portal beide intermediate-certificaten mee, zodat apparaten met alleen de oude root het nog vertrouwen. Staat de nieuwe root overal, kies dan **Overgang afronden**.

Gaat er onderweg iets mis, dan kun je het opnieuw starten; stappen die al gedaan zijn, worden overgeslagen. Lukt het herstarten van step-ca niet, dan worden de oude certificaten teruggezet.

## Meerdere intermediates (per domein of netwerk)

Naast de standaard-intermediate kun je extra intermediates uitrollen: **PKI-beheer → Intermediates → Intermediate uitrollen**.
In de pop-up vul je in:

- naam (CN), korte naam (bijv. `lab`), sleuteltype en geldigheid (nooit langer dan de root);
- **name constraints**: toegestane domeinen (inclusief subdomeinen), toegestane netwerken (CIDR) en uitgesloten domeinen;
- de ACME-hostnaam (standaard `ca-<korte naam>.<eerste domein>`, bijv. `ca-lab.lab.thuis.lan`);
- de root-passphrase en het root-sleutelbestand. De offline root gaat even aan om te tekenen en daarna weer uit.

Wat er gebeurt:

- Elk intermediate draait als eigen step-ca: container `rzpki-ca-<korte naam>`, database `stepca_<korte naam>` en een eigen poort (9001-9020).
- Het intermediate krijgt name constraints (critical). Het tekent alleen namen binnen zijn domeinen en netwerken; daarbuiten weigeren browsers en OpenSSL het certificaat, ook als de sleutel uitlekt. Geef je alleen domeinen op, dan mag het intermediate geen IP-adressen tekenen.
- step-ca maakt zijn eigen TLS-certificaat met hetzelfde intermediate. Daarom moet de ACME-hostnaam binnen de domeinen vallen. Zet die naam in je DNS op het IP van de PKI-server.
- Openbaar: `/ca/intermediate-<korte naam>.crt` (en `.pem`) en de CRL `/crl/ica-<korte naam>.crl`. Certificaten krijgen deze adressen als AIA en CRL.

Gebruik:

- In een template kies je bij **Intermediate** welk intermediate tekent. Aanvragen met namen buiten zijn beperkingen worden meteen geweigerd, met de reden erbij.
- ACME: `https://ca-lab.lab.thuis.lan:9001/acme/acme/directory` (de PKI-pagina toont het juiste adres).
- Intrekken, downloads (fullchain, PFX) en de certificatenlijst werken voor alle intermediates. Het juiste intermediate wordt automatisch gekozen.
- Vervang je de root, dan worden ook de extra intermediates opnieuw getekend (zelfde sleutel en beperkingen).
- Backups nemen de extra databases, volumes en containers mee.

Al geïnstalleerd vóór deze versie? Open dan de poorten in de firewall:

```bash
sudo firewall-cmd --permanent --add-port=9001-9020/tcp
```

```bash
sudo firewall-cmd --reload
```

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

**Voorbeeld vóór het indienen.** Zodra je in het portal een CSR plakt of een bestand kiest (of bij een sleutel van het portal de naam invult), zie je meteen wat er in het certificaat komt:
naam, SAN's, geldigheid, doel, sleutel en de CA die het uitgeeft. Bij een CSR zie je ook de inhoud van de CSR zelf: velden, sleutel, of de handtekening klopt en de SHA-256 van de publieke sleutel, zodat je kunt nagaan of de CSR bij de sleutel op je apparaat hoort.
Velden die het template vervangt of weglaat (bijv. een andere organisatie) worden genoemd.
De aanvraag wordt direct getoetst aan dezelfde regels als bij het indienen. Bij een harde fout (sleuteltype, wildcard, domein, geldigheid) kun je niet indienen.
Bij zachte punten krijg je een waarschuwing: de CN staat niet bij de SAN's, er zijn geen SAN's, er bestaat al een geldig certificaat voor die naam (dan wijst hij je op **Vernieuwen**) of je hebt al een aanvraag in behandeling.
Plak je per ongeluk een certificaat of een privésleutel, dan zegt het portal dat ook. Er wordt niets opgeslagen.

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

**Eigen certificaten intrekken via de API.** Een token met **Mag eigen certificaten intrekken** (aan te zetten bij het
maken van de token, of later in de lijst bij **API-tokens**) kan certificaten intrekken die met hetzelfde account zijn
aangevraagd: `POST /api/v1/certs/<serienummer>/revoke` met `{"reason": 4}` (Vervangen) of `{"reason": 5}` (Niet meer in
gebruik). Andermans certificaten en de reden *Sleutel gecompromitteerd* blijven handwerk in het portal. Elke intrekking
staat in het auditlog met de naam van de token, en de CRL wordt meteen opnieuw gemaakt. RzSense gebruikt dit om
certificaten in te trekken die hij zelf aanvroeg en niet meer gebruikt.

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

### Automatisch installeren en vernieuwen (`rzpki deploy`)

Voor apps in Podman of Docker doet de CLI alles zelf: certificaat aanvragen, bestanden neerzetten, de app instellen, de container herstarten, controleren en op tijd vernieuwen. Het commando maak je in het portal onder **Installaties** (of via **Netwerk → Vervangen door RzPKI-certificaat** bij een dienst met een vreemd of zelfondertekend certificaat).

```bash
sudo rzpki deploy add --container sabnzbd --cn sabnzbd.thuis.lan        # profiel wordt uit de image geraden
sudo rzpki deploy add --container sonarr  --cn sonarr.thuis.lan
sudo rzpki deploy add qbit --profile qbittorrent --container qbittorrent --cn qbit.thuis.lan
sudo rzpki deploy timer                                                   # dagelijkse systemd-timer
rzpki deploy list
```

| Profiel | Bestand | Past aan | HTTPS-poort |
|---|---|---|---|
| `sabnzbd` | PEM (fullchain + sleutel) | `sabnzbd.ini` | 9090 (HTTP blijft op 8080) |
| `sonarr`, `radarr`, `lidarr`, `readarr`, `prowlarr`, `whisparr` | PFX met wachtwoord | `config.xml` | SslPort (9898 / 6868 / 6969) |
| `qbittorrent` | PEM | `qBittorrent.conf` | zelfde poort als de WebUI (zet in de *arr-apps "Use SSL" aan) |
| `nzbget` | PEM | `nzbget.conf` | 6791 |
| `jellyfin` | PFX | `network.xml` | 8920 |
| `tautulli` | PEM | `config.ini` | zelfde poort (8181) |
| `pem`, `pfx` | losse bestanden in `--dir` | niets; herstart de container of `--reload "commando"` | |

Bazarr, Overseerr en Jellyseerr hebben geen eigen HTTPS: zet er een reverse proxy voor.

Wat een run doet:
- **Container zoeken** met `podman`/`docker inspect`: de configmap (de map op `/config`), de gepubliceerde poorten, ook als de app het netwerk van een andere container gebruikt (`--network container:vpn`). Als root vindt hij ook rootless containers van gebruikers (of geef `--podman-user` op).
- **Aanvragen** met een nieuwe sleutel als er nog niets staat, als de sleutel niet bij het certificaat past, als een naam ontbreekt of als 2/3 van de looptijd voorbij is. Een vernieuwing wordt in het portal aan de vorige aanvraag gekoppeld. Moet een aanvraag worden goedgekeurd, dan bewaart de CLI de sleutel (0600) en installeert de volgende run hem (exitcode 2 tot dan).
- **Installeren** in `<configmap>/rzpki/` met de eigenaar van de configmap (PUID), sleutel 0600, atomair.
- **App instellen**: alleen de HTTPS-instellingen, met een eenmalige kopie `*.rzpki-backup`. Is er iets aan de config veranderd, dan gaat het als stop → aanpassen → start (apps schrijven hun config bij het afsluiten); anders alleen een herstart.
- **Controleren**: TLS-verbinding met de CN als SNI op de gepubliceerde poort. Het geserveerde serienummer moet het nieuwe zijn en de keten moet kloppen. Serveert de app nog het oude certificaat, dan herstart hij één keer. Stuurt de app de intermediate niet mee, dan is de status *waarschuwing*.
- **Melden** aan het portal: **Installaties** toont per app de status, en het certificaat en de aanvraag tonen waar ze geïnstalleerd zijn. Een mislukte installatie, of een installatie die zich 3 dagen niet meldt (timer staat stil), komt op het dashboard en in Home Assistant.

### SSH-certificaten

Menu **SSH**. Een beheerder zet eerst de SSH-CA aan. step-ca maakt dan twee SSH-sleutels in de intermediate-container: één voor gebruikers en één voor hosts. Die sleutels gaan mee in de backup.

- **Gebruikerscertificaat**: plak je publieke sleutel, of gebruik `rzpki ssh login`. Je krijgt een certificaat dat standaard 16 uur geldig is, voor je eigen gebruikersnaam als principal. Beheerders mogen andere principals opgeven (bijv. `root`). Geen `authorized_keys` meer nodig.
- **Op een Mac**: download de CLI met curl (niet via de browser, anders blokkeert macOS het onbekende programma):
  ```bash
  sudo curl -fsSL https://pki.thuis.lan/downloads/rzpki-darwin-arm64 -o /usr/local/bin/rzpki   # Intel: rzpki-darwin-amd64
  sudo chmod +x /usr/local/bin/rzpki
  rzpki config --server https://pki.thuis.lan --token rzp_...
  rzpki ssh login
  ```
- **Hostcertificaat** (alleen beheerders): `sudo rzpki ssh host --install` op de server. Dit maakt het certificaat en zet `HostCertificate` en `TrustedUserCAKeys` in `/etc/ssh/sshd_config.d/50-rzpki.conf`. Daarna controleert het met `sshd -t` en herlaadt sshd.
- **Clients**: `rzpki ssh trust` zet `@cert-authority *.thuis.lan …` in `known_hosts`. Geen "fingerprint ja/nee"-vraag meer.
- Publiek: `/ssh/user_ca.pub` en `/ssh/host_ca.pub`.
- API: `POST /api/v1/ssh/user` (`public_key`, optioneel `hours`, `principals`), `POST /api/v1/ssh/host` (`public_key`, `hostnames`, `days`) en `GET /api/v1/ssh`.
- Geldigheid (standaard en maximum) stel je in onderaan de SSH-pagina.
- SSH-certificaten zijn niet via een CRL in te trekken. Houd gebruikerscertificaten daarom kort geldig.

Server handmatig instellen:

```bash
curl -fsSL https://pki.thuis.lan/ssh/user_ca.pub -o /etc/ssh/rzpki_user_ca.pub
```

```bash
echo 'TrustedUserCAKeys /etc/ssh/rzpki_user_ca.pub' > /etc/ssh/sshd_config.d/50-rzpki.conf
```

```bash
systemctl reload sshd
```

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

### Toegang tot een template aanvragen

Alleen beheerders maken en wijzigen templates. Mag je een template niet gebruiken, dan zie je het onder **Aanvragen → Andere templates** en kun je **toegang aanvragen** met een korte reden. Beheerders krijgen daarvan een mail en een teller bij **Templates**. Een beheerder keurt goed (voor altijd, of 7/30/90/365 dagen) of wijst af, met een opmerking; jij krijgt daarvan een mail. Verleende toegang kan de beheerder later intrekken.

- Wie in het template bij **uitsluiten** staat, kan geen toegang aanvragen.
- Een template kan op **niet aan te vragen** staan; dan zien gebruikers zonder recht het helemaal niet.
- Toegang op verzoek geeft alleen recht om het template te kiezen. Of een aanvraag automatisch wordt uitgegeven of eerst goedgekeurd moet worden, blijft zoals het template zegt.

## Mail (SMTP)

Onder **Instellingen → Mail** vul je een SMTP-server in (STARTTLS, TLS of zonder; met of zonder login). Het wachtwoord staat versleuteld in de database. Met **Testmail sturen** probeer je de ingevulde waarden uit, ook vóór het opslaan en naar een adres naar keuze. Je ziet dan of de mailserver de mail heeft aangenomen (met zijn antwoord, bijv. `250 queued as …`) of waarom hij is geweigerd, met een tip (verkeerde poort bij TLS/STARTTLS, certificaat niet vertrouwd, inloggen mislukt, afzender geweigerd) en het hele gesprek met de server (wachtwoord gemaskeerd). Onder **Laatst verstuurde mails** staan de recente mails en tests, verstuurd of mislukt. Let op de combinatie: STARTTLS hoort bij poort 587, TLS/SSL bij poort 465. Je kiest zelf welke meldingen er gaan:

- toegangsverzoeken voor templates (naar beheerders) en de beslissing (naar de aanvrager);
- certificaataanvragen die op goedkeuring wachten (naar goedkeurders) en goedkeuring of afwijzing (naar de aanvrager);
- systeem: nieuwe versie beschikbaar, update gelukt of teruggedraaid, mislukte backup;
- certificaten die bijna verlopen (naar de aanvrager én de beheerders), zie hieronder;
- problemen die de netwerkscan vindt (alleen als er iets veranderd is);
- een weekoverzicht op maandagochtend.

## Pushover (pushmeldingen)

Onder **Instellingen → Pushover** vul je het API-token van een Pushover-applicatie en je gebruikers- (of groeps)sleutel in, optioneel één apparaat. Beide staan versleuteld in de database. Met **Testmelding sturen** probeer je het uit, ook vóór het opslaan.

- Per soort melding zet je Pushover aan of uit, los van de mail. Pushover werkt ook als er geen mailserver is ingesteld.
- Standaard aan: aanvragen die wachten, toegangsverzoeken, systeem (hoge prioriteit: update/backup mislukt), verloop en netwerkproblemen. Standaard uit: weekoverzicht en besluiten (die gaan naar de aanvrager).
- De link uit de melding wordt een knop in de Pushover-app.
- Lukt versturen niet, dan staat de fout in het auditlog en onder de instellingen.
- Het portal heeft uitgaand verkeer naar `api.pushover.net` (443) nodig.

## Verlopen voorkomen

- **Verloopmails.** Een certificaat krijgt een mail op de waarschuwingstermijn van zijn template (standaard 30 dagen), en daarna op 14, 7 en 1 dag(en) vooraf. De mail gaat naar de aanvrager en de beheerders, met een link om met één klik te vernieuwen en (als de netwerkscan het weet) op welke apparaten het certificaat draait. Is er al een nieuwer certificaat met dezelfde namen, dan komt er geen mail. ACME-certificaten vernieuwen zichzelf; daarvoor komt alleen een mail op 7 en 1 dag(en) vooraf, als het vernieuwen kennelijk niet lukt.
- **Root-CRL en de CA's.** De root-CRL geeft een mail op 30, 14, 7, 3 en 1 dag(en) vooraf; de intermediate en de root zelf op 365, 180, 90, 30 en 7 dagen.
- **Vernieuwen met één klik.** Op een aanvraag (en vanaf het certificaat) staat **Vernieuwen**: een nieuwe aanvraag met dezelfde namen, hetzelfde template en dezelfde geldigheid. Kies een nieuwe sleutel (aanbevolen) of laat dezelfde CSR opnieuw tekenen. Een template met goedkeuring gaat ook bij vernieuwen langs een goedkeurder.
- **Tijdlijn.** Per aanvraag en certificaat zie je wanneer het is aangevraagd, goedgekeurd, gedownload, vernieuwd of ingetrokken, en door wie.
- **Installatiehulp.** Bij de download staat per apparaat hoe je het certificaat installeert: Proxmox VE en Backup Server, TrueNAS, AdGuard Home, UniFi OS en zelf gehoste UniFi Network, SABnzbd, Home Assistant, Synology, Nginx Proxy Manager, Linux (nginx/Apache) en Windows (IIS/RDP), met de bestandsnamen uit je download.

## Netwerkscan

**Beheer → Netwerk** zoekt TLS-diensten op je netwerk. Je geeft zelf op wat er gescand wordt: bereiken (`192.168.2.0/24`, `192.168.2.10-50`), losse namen of IP-adressen, en namen met een poort (`truenas.thuis.lan:443`). De poorten vul je zelf aan (standaard 443, 8443, 8006, 8007, 9443, 5001, 8080, 9090, 9898, 6868, 6969, 6791, 8920, 636, 853, 993, 995, 465). De agent scant vanaf de host, dus ook apparaten buiten het containernetwerk.

Per dienst zie je welk certificaat erop staat en wie het uitgaf, wanneer het verloopt, en of het:
- vertrouwd wordt door deze PKI (ook de vorige root tijdens een rootwissel) of door een publieke CA;
- een **onvolledige keten** heeft (de intermediate wordt niet meegestuurd), zelfondertekend is of door een onbekende CA is uitgegeven;
- bij de **naam** past waarmee je het apparaat aanspreekt (bij IP-adressen via reverse DNS);
- in de goede volgorde staat, niet verlopen of ingetrokken is, en of er al een **nieuwer certificaat** klaarstaat dat nog niet is geïnstalleerd.

Een certificaat van deze PKI wordt gekoppeld aan het uitgegeven certificaat. Bij een dienst met een vreemd of zelfondertekend certificaat staat **Vervangen door RzPKI-certificaat**: dat maakt het `rzpki deploy`-commando (profiel geraden uit de poort), of vult met **Handmatig** een aanvraag voor. Een dienst die door `rzpki deploy` wordt beheerd, krijgt een label met de status. Een dienst die je niet wilt volgen, zet je op **Negeren**. Scannen kan met de hand of automatisch (elke dag of elke week). Een naam blijft in de lijst staan als hij niet meer reageert, zodat je ziet dat een apparaat wegvalt.

## Home Assistant

Onder **Instellingen → Home Assistant** vul je het adres van Home Assistant in (bijv. `http://homeassistant.thuis.lan:8123`) en een langlevend toegangstoken. De portal stuurt dan elke 5 minuten sensoren naar Home Assistant; in Home Assistant hoef je niets in te stellen:

| Sensor | Betekenis |
|---|---|
| `binary_sensor.rzpki_ok` | aan = er is een probleem (lijst in het attribuut `problemen`) |
| `binary_sensor.rzpki_ca_online` | draait de intermediate CA |
| `sensor.rzpki_bijna_verlopen` | aantal certificaten dat binnen 30 dagen verloopt |
| `sensor.rzpki_eerstvolgend_verloop` | dagen tot het eerstvolgende certificaat verloopt |
| `sensor.rzpki_root_crl_dagen` | dagen tot de root-CRL verloopt |
| `sensor.rzpki_netwerk_problemen` | diensten met een probleem volgens de netwerkscan |
| `sensor.rzpki_laatste_backup` | tijdstip van de laatste geslaagde backup |
| `binary_sensor.rzpki_update` | update beschikbaar |

Met **Nu versturen (test)** zie je meteen of het werkt. Bij https wordt het certificaat van Home Assistant gecontroleerd; een certificaat van deze PKI wordt vertrouwd. Liever zelf ophalen? `GET /api/v1/status` met een API-token van een beheerder geeft hetzelfde als JSON.

## Root op je apparaten

`http://<fqdn>/ca` is een pagina voor iedereen, zonder inloggen en ook via gewoon http (zodat een nieuw apparaat hem al kan openen). Er staat een QR-code voor je telefoon, de SHA-256-vingerafdruk om te controleren, een profiel voor iPhone, iPad en Mac (`/ca/root.mobileconfig`) en stappen voor Android, Windows, Linux en containers.

## Updates

**Beheer → Updates** laat de geïnstalleerde versie zien en de nieuwste versie in het gekozen **updatekanaal**:

- **Releases (aanbevolen):** alleen gepubliceerde versies, git-tags `vX.Y.Z` in de repository. Je ziet ook de releasenotes.
- **Main (nieuwste versie):** elke nieuwe commit op de branch `main` wordt aangeboden, als `main @ abc1234`. Handig als je nieuwe functies meteen wilt, zonder op een release te wachten. De server blijft daarbij op de branch `main` staan, dus `git pull` op de opdrachtregel blijft ook werken.

Elke 6 uur wordt gecontroleerd, of direct met **Nu controleren**; na het wisselen van kanaal gebeurt dat meteen. Je ziet de lijst met wijzigingen.

**Nu bijwerken** (met je wachtwoord en, als je die gebruikt, je 2FA-code) doet het volgende:

1. Het portal toont een onderhoudspagina.
2. Er wordt een vangnet gemaakt: een versleutelde backup van databases en config.
3. De nieuwe versie wordt opgehaald (`git checkout <tag>`, of bij kanaal main de commit op `main`) en `install.sh --update` bouwt en herstart alles.
4. Daarna wordt gecontroleerd of portal en CA werken.
5. Lukt dat niet, dan gaat alles automatisch **terug naar de vorige versie, inclusief de database**. Certificaten die in de tussentijd zijn uitgegeven of ingetrokken, blijven in de CA behouden.

Uitgegeven certificaten blijven al die tijd geldig; alleen ACME en de CRL zijn tijdens het herstarten even weg. Het log van elke update staat bij **Geschiedenis**.

**Automatisch bijwerken** zet je aan op dezelfde pagina, met een tijdstip naar keuze (bijvoorbeeld 's nachts). Een versie die eerder mislukte, probeert de planning niet elke nacht opnieuw; met de knop kan het wel.

Achter de schermen: het portal en de agent hebben geen rootrechten. Een opdracht komt als bestand in `~rzpki/.local/share/rzpki/ops/` en wordt uitgevoerd door de root-helper `/usr/local/sbin/rzpki-ops` (systemd `rzpki-ops.path`, plus `rzpki-ops-tick.timer` voor planning). Die accepteert alleen vaste opdrachten met gecontroleerde argumenten. Status en logs staan in `/var/lib/rzpki-ops`.

## Backup en herstel

**Beheer → Backup.** Backups zijn één bestand (`.rzbak`) en altijd versleuteld.

**Herstelsleutel.** De eerste keer maak je een **herstelcode** (`RZB1-XXXXX-…`). Die zie je één keer: schrijf hem op of zet hem in je wachtwoordmanager, en bevestig hem door hem in te typen. De server bewaart alleen het publieke deel, dus backups maken kan altijd, maar openen kan alleen met de code. De code staat nergens op de server. Versleuteling: ML-KEM-1024 + X25519 (post-quantum hybride, net als de root-vault) met AES-256-GCM. Een nieuwe code maken kan; oude backups blijven dan alleen met de oude code te openen.

**Twee soorten backup:**

| Soort | Inhoud | Gebruik |
|---|---|---|
| **Volledig** | beide databases, de volumes van CA, portal en root (de root alleen in zijn vault-versleuteling), config, wachtwoorden en Quadlets | nieuwe server, of na een grote fout |
| **Databases** | gebruikers, aanvragen, templates, sleutelkluis, instellingen en de certificaten- en intrekkingenlijst van de CA | een vergissing in het portal terugdraaien |

De root-vaultsleutel en de wachtwoorden van de sleutelkluis zitten **nooit** in een backup.

**Maken:** met **Backup maken**, of automatisch via **Planning** (dagelijks of wekelijks, tijdstip naar keuze). Je stelt ook in hoeveel backups bewaard blijven, op de server en op de doellocatie. Op de opdrachtregel: `sudo /opt/rzpki/deploy/rzpki-backup.sh [full|db]`.

**Doellocatie.** Elke backup komt eerst op de server (`~rzpki/.local/share/rzpki/backups`) en wordt dan gekopieerd naar:

- een **map** op de server, bijvoorbeeld een NFS- of SMB-koppeling uit `/etc/fstab`;
- een **SMB-share** (bijvoorbeeld TrueNAS), met gebruiker en wachtwoord;
- een **NFS-export**;
- **SFTP**, met een SSH-sleutel die het portal voor je maakt (de publieke sleutel zet je in `authorized_keys` op de NAS).

Met **Opslaan en testen** wordt er een testbestand geschreven en weer verwijderd. Onder **Backups op de doellocatie** zie je wat daar staat, en kun je een backup terug **ophalen** naar de server.

**Terugzetten in het portal.** Kies bij een backup **terugzetten**, kies wat je terugzet (alleen de databases, of alles bij een volledige backup), en vul de herstelcode en je wachtwoord in. Er wordt eerst een vangnet-backup van de huidige toestand gemaakt. Standaard blijven certificaten en intrekkingen van ná de backup in de CA behouden; zo wordt een ingetrokken certificaat niet ineens weer geldig. Tijdens het terugzetten toont het portal een onderhoudspagina. Een backup van elders zet je eerst op de server met **Backup uploaden**.

**Nieuwe server (disaster recovery):**

```bash
sudo dnf -y install git
sudo git clone https://github.com/rembrand20/RzPKI /opt/rzpki
cd /opt/rzpki
sudo ./install.sh --restore /pad/naar/rzpki-full-....rzbak
```

Het script installeert alles en vraagt om de herstelcode. Daarna draaien portal en CA weer met dezelfde certificaten, gebruikers en sleutels. Gebruik dezelfde FQDN en hetzelfde IP-adres (of pas de DNS aan). Daarna zet je in het portal de doellocatie en planning opnieuw aan als die anders moeten.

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
- **Backup**: zie [Backup en herstel](#backup-en-herstel).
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
- toegang tot templates aanvragen, goedkeuren (ook tijdelijk), afwijzen en intrekken, met mails via een test-SMTP-server
- root vervangen bij een vergeten passphrase: bestaande certificaten geldig onder de nieuwe én de oude root, oude CRL blijft staan, overgang afronden, en verder gaan na een onderbreking
- backups: herstelcode, versleuteling, planning, bewaartermijn, doellocatie (map), ophalen, uploaden; databases terugzetten met behoud van intrekkingen; volledig herstel via de CLI
- updates via een test-repository: gelukte update, en een kapotte release die automatisch wordt teruggedraaid (inclusief database); ook via het kanaal main (terugzetten blijft op de branch `main`)
- testmail met diagnose: gelukt, verkeerde poort bij TLS en STARTTLS, fout wachtwoord, certificaat niet vertrouwd, dichte poort, onbekende naam
- netwerkscan tegen testservers: volledige keten, keten zonder intermediate, zelfondertekend, naam die niet klopt, onbekende naam, negeren
- verloopmails, netwerkmail en weekoverzicht (geen dubbele mails bij een tweede run); Home Assistant tegen een test-API (goed en fout token, dichte poort); `/api/v1/status`
- vernieuwen met nieuwe sleutel en met dezelfde CSR, tijdlijn, installatiehulp, de root-pagina en het iOS-profiel

**Nog niet getest op een echte Rocky-host:**
- `install.sh`, de Quadlets en de agent in combinatie met echte Podman (o.a. de `tmpfs` van de root en de multi-stage image-build)
- de Windows `certreq`-route van de CLI
- `rzpki-ops` met echte systemd-units, en de doellocaties SMB, NFS en SFTP

Meld problemen gerust.

## Structuur

```
install.sh                 installatie op de host
agent/                     rzpki-agent (Go, alleen stdlib; ook backup, herstel en de netwerkscan)
cli/                       rzpki CLI (Go, alleen stdlib)
containers/root/           root CA-image (Rocky minimal + OpenSSL + rzpki-root + rzpki-vault)
containers/root/vault/     rzpki-vault: ML-KEM-1024 + X25519 versleuteling van de root (Go)
containers/portal/         portal-image (PHP 8.3 + Apache)
deploy/                    Quadlets, agent-service, rzpki-ops (updates/backups als root) en units
```
