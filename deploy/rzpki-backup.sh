#!/usr/bin/env bash
# Rz//PKI backup — draai als root:  sudo /opt/rzpki/deploy/rzpki-backup.sh /pad/naar/backupmap
# Maakt één tar.gz met: alle Podman-volumes (root CA, step-ca, portal), een MariaDB-dump en de config.
# Het root-volume bevat alleen het post-quantum versleutelde archief (root.vault) en de publieke sleutel.
# Zonder de losse vault-sleutel (.key) én de root-passphrase is de root niet te gebruiken: bewaar die apart.
# LET OP: de backup bevat wel de onversleutelde intermediate-sleutel (rzpki-ca). Bewaar hem veilig.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Draai als root"; exit 1; }
DST="${1:?Geef een doelmap op}"
U=rzpki; UIDN=$(id -u $U); H=$(getent passwd $U | cut -d: -f6)
as_user() { (cd /tmp && runuser -u $U -- env XDG_RUNTIME_DIR=/run/user/$UIDN HOME="$H" "$@"); }
TS=$(date +%Y%m%d-%H%M%S); W=$(mktemp -d); chmod 700 "$W"; chown $U "$W"

echo "==> MariaDB-dump"
as_user podman exec rzpki-db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --all-databases --single-transaction' > "$W/mariadb.sql"
for v in rzpki-root rzpki-ca rzpki-portal; do
  if as_user podman volume exists $v; then
    echo "==> Volume $v"
    as_user podman volume export $v -o "$W/$v.tar"
  fi
done
cp -a "$H/.config/rzpki" "$W/config"
mkdir -p "$DST"
tar -C "$W" -czf "$DST/rzpki-backup-$TS.tar.gz" .
chmod 600 "$DST/rzpki-backup-$TS.tar.gz"
rm -rf "$W"
sha256sum "$DST/rzpki-backup-$TS.tar.gz"
echo "Klaar. Herstellen: podman volume import <naam> <naam>.tar en mariadb < mariadb.sql (zie README)."
