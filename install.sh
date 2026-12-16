#!/usr/bin/env bash
# =============================================================================
#  Rz//PKI installatie — Rocky Linux 9/10
#
#  Installeert: gebruiker 'rzpki' (rootless Podman), host-agent, MariaDB- en
#  portal-container. De root CA en intermediate CA installeer je daarna vanuit
#  het portal (https://<ip>/).
#
#  Gebruik:  sudo ./install.sh                      (eerste installatie)
#            sudo ./install.sh --update             (code bijwerken, data blijft staan;
#                                                    of in het portal: Beheer → Updates)
#            sudo ./install.sh --restore <.rzbak>   (nieuwe server, daarna een volledige
#                                                    backup terugzetten met je herstelcode)
# =============================================================================
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Draai als root (sudo)"; exit 1; }

REPO="$(cd "$(dirname "$0")" && pwd)"
SVC_USER=rzpki
STEPCA_IMAGE="docker.io/smallstep/step-ca:0.28.4"
MARIADB_IMAGE="docker.io/library/mariadb:11.4"
UPDATE=0; RESTORE=""
case "${1:-}" in
  --update) UPDATE=1 ;;
  --restore)
    RESTORE=$(readlink -f "${2:-}" 2>/dev/null || true)
    [[ -f $RESTORE ]] || { echo "Gebruik: sudo ./install.sh --restore <backup.rzbak>"; exit 1; }
    head -c 6 "$RESTORE" | grep -q '^RZBAK' || { echo "$RESTORE is geen Rz//PKI-backup (.rzbak)"; exit 1; } ;;
  "") ;;
  *) echo "Onbekende optie $1 (gebruik --update of --restore <bestand>)"; exit 1 ;;
esac

say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
as_user() { (cd /tmp && runuser -u "$SVC_USER" -- env XDG_RUNTIME_DIR="/run/user/$UID_SVC" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_SVC/bus" HOME="$HOME_SVC" "$@"); }
randpw() { openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 32; }

. /etc/os-release
say "Systeem: $PRETTY_NAME"

say "Pakketten installeren"
dnf -y install podman golang git openssl jq curl firewalld policycoreutils-python-utils cifs-utils nfs-utils openssh-clients >/dev/null

say "Servicegebruiker '$SVC_USER' (rootless Podman)"
id "$SVC_USER" &>/dev/null || useradd -m -s /bin/bash "$SVC_USER"
UID_SVC=$(id -u "$SVC_USER"); HOME_SVC=$(getent passwd "$SVC_USER" | cut -d: -f6)
chmod 700 "$HOME_SVC"
grep -q "^$SVC_USER:" /etc/subuid || usermod --add-subuids 200000-265535 --add-subgids 200000-265535 "$SVC_USER"
loginctl enable-linger "$SVC_USER"
for i in $(seq 1 20); do [[ -d /run/user/$UID_SVC ]] && break; sleep 0.5; done

say "Journal op schijf (dan kan '$SVC_USER' de logs van zijn eigen containers lezen)"
if [[ ! -d /var/log/journal ]]; then
  mkdir -p /var/log/journal
  systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
  systemctl restart systemd-journald
fi

say "Rootless containers mogen poort 80/443 gebruiken"
echo "net.ipv4.ip_unprivileged_port_start=80" > /etc/sysctl.d/90-rzpki.conf
sysctl -q --system

say "Firewall: 80, 443 (portal), 9000 (ACME / step-ca) en 9001-9020 (extra intermediates)"
systemctl enable --now firewalld >/dev/null
firewall-cmd -q --permanent --add-service=http --add-service=https
firewall-cmd -q --permanent --add-port=9000/tcp --add-port=9001-9020/tcp
firewall-cmd -q --reload

CFG="$HOME_SVC/.config/rzpki"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 700 "$CFG" "$HOME_SVC/.config/containers/systemd" \
  "$HOME_SVC/.config/systemd/user" "$HOME_SVC/.local/bin" "$HOME_SVC/.local/share/rzpki" \
  "$HOME_SVC/.local/share/rzpki/state" "$HOME_SVC/.local/share/rzpki/backups" "$HOME_SVC/.local/share/rzpki/ops"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 755 "$HOME_SVC/.local/share/rzpki/run" \
  "$HOME_SVC/.local/share/rzpki/downloads" "$CFG/db-init"
# install -d maakt tussenliggende mappen als root aan; rootless Podman weigert die.
chown "$SVC_USER:$SVC_USER" "$HOME_SVC/.config" "$HOME_SVC/.config/containers" "$HOME_SVC/.config/systemd" \
  "$HOME_SVC/.local" "$HOME_SVC/.local/share"

if [[ ! -f "$CFG/db.env" ]]; then
  say "Wachtwoorden en configuratie genereren"
  ROOTPW=$(randpw); PORTALPW=$(randpw); STEPPW=$(randpw)
  cat > "$CFG/db.env" <<EOF
MARIADB_ROOT_PASSWORD=$ROOTPW
MARIADB_AUTO_UPGRADE=1
EOF
  cat > "$CFG/portal.env" <<EOF
DB_HOST=rzpki-db
DB_NAME=rzpki_portal
DB_USER=portal
DB_PASS=$PORTALPW
STEPCA_DB=stepca
CA_URL=https://rzpki-ca:9000
CA_PUBLIC_PORT=9000
AGENT_SOCKET=/run/rzpki/agent.sock
TZ=Europe/Amsterdam
EOF
  cat > "$CFG/agent.env" <<EOF
STEPCA_DB_PASSWORD=$STEPPW
RZPKI_STEPCA_IMAGE=$STEPCA_IMAGE
RZPKI_ROOT_IMAGE=localhost/rzpki-root:latest
RZPKI_CA_PORT=9000
RZPKI_NETWORK=rzpki.network
EOF
  cat > "$CFG/db-init/01-rzpki.sql" <<EOF
CREATE DATABASE IF NOT EXISTS rzpki_portal CHARACTER SET utf8mb4;
CREATE DATABASE IF NOT EXISTS stepca;
CREATE USER IF NOT EXISTS 'portal'@'%' IDENTIFIED BY '$PORTALPW';
CREATE USER IF NOT EXISTS 'stepca'@'%' IDENTIFIED BY '$STEPPW';
GRANT ALL PRIVILEGES ON rzpki_portal.* TO 'portal'@'%';
GRANT SELECT ON stepca.* TO 'portal'@'%';
GRANT ALL PRIVILEGES ON stepca.* TO 'stepca'@'%';
FLUSH PRIVILEGES;
EOF
  chown -R "$SVC_USER:$SVC_USER" "$CFG"
  chmod 600 "$CFG"/*.env
  chmod 644 "$CFG/db-init/01-rzpki.sql"   # leesbaar voor mysql-gebruiker in de container
fi

say "Agent en rzpki CLI bouwen (Go)"
VERSION=$(git -C "$REPO" describe --tags --always 2>/dev/null || echo dev)
GOMINOR=$(go version 2>/dev/null | grep -Eo 'go1\.[0-9]+' | head -1 | cut -d. -f2 || true)
GOWORK=/tmp/rzpki-go; rm -rf "$GOWORK"; mkdir -p "$GOWORK/out"; cp -r "$REPO/agent" "$REPO/cli" "$GOWORK/"
if [[ -n $GOMINOR && $GOMINOR -ge 24 ]]; then
  gobuild() { # map uitvoer GOOS GOARCH
    ( cd "$GOWORK/$1" && GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=$3 GOARCH=$4 \
        go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$GOWORK/out/$2" . )
  }
else
  # Go op de host is ouder dan 1.24 (nodig voor ML-KEM): bouwen in een Go-container
  echo "Go op deze server is te oud (go1.${GOMINOR:-?}); bouwen in een container"
  chown -R "$SVC_USER:$SVC_USER" "$GOWORK"
  as_user podman pull -q docker.io/library/golang:1.24 >/dev/null
  gobuild() {
    as_user podman run --rm -v "$GOWORK:/w:Z" -w "/w/$1" -e GOTOOLCHAIN=local -e GOFLAGS=-mod=mod -e CGO_ENABLED=0 \
      -e GOOS="$3" -e GOARCH="$4" docker.io/library/golang:1.24 \
      go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "/w/out/$2" .
  }
fi
gobuild agent rzpki-agent linux "$(go env GOARCH 2>/dev/null || echo amd64)"
install -o "$SVC_USER" -g "$SVC_USER" -m 755 "$GOWORK/out/rzpki-agent" "$HOME_SVC/.local/bin/rzpki-agent"
DL="$HOME_SVC/.local/share/rzpki/downloads"
for t in linux/amd64 linux/arm64 windows/amd64 darwin/arm64 darwin/amd64; do
  os=${t%/*}; arch=${t#*/}; ext=""; [[ $os == windows ]] && ext=".exe"
  gobuild cli "rzpki-$os-$arch$ext" "$os" "$arch"
  install -m 644 "$GOWORK/out/rzpki-$os-$arch$ext" "$DL/"
done
rm -rf "$GOWORK"
chown -R "$SVC_USER:$SVC_USER" "$DL"; chmod 644 "$DL"/*

if [[ $UPDATE -eq 1 ]]; then
  # Een draaiende root (oude versie) eerst stoppen; het nieuwe image bevat rzpki-vault.
  as_user systemctl --user stop rzpki-root.service 2>/dev/null || true
fi

say "Container-images bouwen en ophalen (duurt een paar minuten)"
rm -rf /tmp/rzpki-build; cp -r "$REPO/containers" /tmp/rzpki-build && chown -R "$SVC_USER:$SVC_USER" /tmp/rzpki-build
as_user podman build -q -f /tmp/rzpki-build/portal/Containerfile -t localhost/rzpki-portal:latest /tmp/rzpki-build
as_user podman build -q -t localhost/rzpki-root:latest /tmp/rzpki-build/root
rm -rf /tmp/rzpki-build
as_user podman pull -q "$MARIADB_IMAGE" "$STEPCA_IMAGE" >/dev/null

say "Quadlets en agent-service installeren"
install -o "$SVC_USER" -g "$SVC_USER" -m 644 "$REPO"/deploy/*.container "$REPO"/deploy/rzpki.network \
  "$HOME_SVC/.config/containers/systemd/"
install -o "$SVC_USER" -g "$SVC_USER" -m 644 "$REPO/deploy/rzpki-agent.service" "$HOME_SVC/.config/systemd/user/"
as_user systemctl --user daemon-reload
as_user systemctl --user enable --now rzpki-agent.service
as_user systemctl --user restart rzpki-agent.service
as_user systemctl --user start rzpki-db.service
echo -n "Wachten op MariaDB"
for i in $(seq 1 60); do
  [[ "$(as_user podman healthcheck run rzpki-db 2>/dev/null && echo ok)" == ok ]] && break
  echo -n "."; sleep 2
done; echo
as_user systemctl --user restart rzpki-portal.service
if [[ $UPDATE -eq 1 ]] && as_user podman container exists rzpki-ca; then
  as_user systemctl --user restart rzpki-ca.service || true
fi

say "Update- en backuphelper (rzpki-ops)"
install -m 700 "$REPO/deploy/rzpki-ops" /usr/local/sbin/rzpki-ops
install -d -m 755 /etc/rzpki
printf 'REPO=%q\nSVC_USER=%q\n' "$REPO" "$SVC_USER" > /etc/rzpki/ops.conf; chmod 644 /etc/rzpki/ops.conf
install -m 644 "$REPO"/deploy/rzpki-ops.service "$REPO"/deploy/rzpki-ops-tick.service "$REPO"/deploy/rzpki-ops-tick.timer /etc/systemd/system/
sed "s#@REQ@#$HOME_SVC/.local/share/rzpki/ops/request.json#" "$REPO/deploy/rzpki-ops.path" > /etc/systemd/system/rzpki-ops.path
systemctl daemon-reload
systemctl enable -q --now rzpki-ops.path rzpki-ops-tick.timer
git config --system --get-all safe.directory 2>/dev/null | grep -qx "$REPO" || git config --system --add safe.directory "$REPO"
# versie-info voor het portal (Updates) bijwerken; tijdens een update vanuit het portal doet rzpki-ops dat zelf
/usr/local/sbin/rzpki-ops check >/dev/null 2>&1 || true

if [[ -n $RESTORE ]]; then
  say "Backup terugzetten: $(basename "$RESTORE")"
  echo -n "Wachten op het portal"
  for i in $(seq 1 60); do curl -sk -o /dev/null --max-time 3 https://127.0.0.1/healthz && break; echo -n "."; sleep 2; done; echo
  B="$HOME_SVC/.local/share/rzpki/backups/$(basename "$RESTORE")"
  [[ $RESTORE -ef $B ]] || install -o "$SVC_USER" -g "$SVC_USER" -m 600 "$RESTORE" "$B"
  as_user "$HOME_SVC/.local/bin/rzpki-agent" backup info "$B" | jq -r '"Backup van \(.created | todate) · \(.type) · versie \(.version) · server \(.host)"' || true
  for try in 1 2 3; do
    read -r -s -p "Herstelcode (RZB1-…): " CODE; echo
    if as_user env RZPKI_BACKUP_CODE="$CODE" "$HOME_SVC/.local/bin/rzpki-agent" backup restore --type full --safety=false --in "$B"; then
      unset CODE; as_user systemctl --user restart rzpki-agent.service; echo "Backup teruggezet."; break
    fi
    unset CODE
    [[ $try -eq 3 ]] && { echo "Terugzetten mislukt. Probeer opnieuw: sudo $REPO/install.sh --restore $RESTORE"; exit 1; }
  done
fi

IP=$(hostname -I | awk '{print $1}')
VER=$(git -C "$REPO" describe --tags --always 2>/dev/null || echo '?')
if [[ $UPDATE -eq 1 ]]; then
cat <<EOF

=============================================================================
 Rz//PKI is bijgewerkt naar $VER.

   Portal:   https://$IP/

 Je gegevens, certificaten en instellingen zijn behouden.
 Volgende keer kun je ook bijwerken via het portal: Beheer → Updates.
=============================================================================
EOF
  exit 0
fi
cat <<EOF

=============================================================================
 Rz//PKI draait.

   Portal:   https://$IP/   (eenmalig self-signed certificaat)

 Volgende stappen in het portal:
   1. Beheerdersaccount aanmaken
   2. Instellingen invullen (FQDN, namen, geldigheid)
   3. PKI → Root CA installeren (kies een sterke passphrase!)
   4. PKI → Intermediate installeren
   5. Root-certificaat op je apparaten installeren (ACME & CLI-pagina)

 Beheer op de host:   sudo -iu $SVC_USER   en dan bijv.
   systemctl --user status rzpki-agent rzpki-portal rzpki-db rzpki-ca
   podman ps -a
=============================================================================
EOF
