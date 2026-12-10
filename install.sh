#!/usr/bin/env bash
# =============================================================================
#  Rz//PKI installatie — Rocky Linux 9/10
#
#  Installeert: gebruiker 'rzpki' (rootless Podman), host-agent, MariaDB- en
#  portal-container. De root CA en intermediate CA installeer je daarna vanuit
#  het portal (https://<ip>/).
#
#  Gebruik:  sudo ./install.sh            (eerste installatie)
#            sudo ./install.sh --update   (code bijwerken, data blijft staan)
# =============================================================================
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Draai als root (sudo)"; exit 1; }

REPO="$(cd "$(dirname "$0")" && pwd)"
SVC_USER=rzpki
STEPCA_IMAGE="docker.io/smallstep/step-ca:0.28.4"
MARIADB_IMAGE="docker.io/library/mariadb:11.4"
UPDATE=0; [[ "${1:-}" == "--update" ]] && UPDATE=1

say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
as_user() { (cd /tmp && runuser -u "$SVC_USER" -- env XDG_RUNTIME_DIR="/run/user/$UID_SVC" \
  DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_SVC/bus" HOME="$HOME_SVC" "$@"); }
randpw() { openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 32; }

. /etc/os-release
say "Systeem: $PRETTY_NAME"

say "Pakketten installeren"
dnf -y install podman golang openssl jq firewalld policycoreutils-python-utils >/dev/null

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

say "Firewall: 80, 443 (portal) en 9000 (ACME / step-ca)"
systemctl enable --now firewalld >/dev/null
firewall-cmd -q --permanent --add-service=http --add-service=https
firewall-cmd -q --permanent --add-port=9000/tcp
firewall-cmd -q --reload

CFG="$HOME_SVC/.config/rzpki"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 700 "$CFG" "$HOME_SVC/.config/containers/systemd" \
  "$HOME_SVC/.config/systemd/user" "$HOME_SVC/.local/bin" "$HOME_SVC/.local/share/rzpki" \
  "$HOME_SVC/.local/share/rzpki/state"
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
export GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0
( cd "$REPO/agent" && go build -trimpath -ldflags "-s -w" -o /tmp/rzpki-agent . )
install -o "$SVC_USER" -g "$SVC_USER" -m 755 /tmp/rzpki-agent "$HOME_SVC/.local/bin/rzpki-agent"
VERSION=$(git -C "$REPO" describe --tags --always 2>/dev/null || echo dev)
DL="$HOME_SVC/.local/share/rzpki/downloads"
for t in linux/amd64 linux/arm64 windows/amd64; do
  os=${t%/*}; arch=${t#*/}; ext=""; [[ $os == windows ]] && ext=".exe"
  ( cd "$REPO/cli" && GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
      -o "$DL/rzpki-$os-$arch$ext" . )
done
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

IP=$(hostname -I | awk '{print $1}')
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
