#!/usr/bin/env bash
# Rz//PKI backup vanaf de opdrachtregel (als root). Gelijk aan Beheer → Backup → Nu maken in het portal:
# een versleutelde backup (.rzbak) met je herstelsleutel, op de server en op de ingestelde doellocatie.
#   sudo /opt/rzpki/deploy/rzpki-backup.sh [full|db]
# Terugzetten: in het portal (Beheer → Backup) of op een nieuwe server:  sudo ./install.sh --restore <bestand>
set -euo pipefail
exec /usr/local/sbin/rzpki-ops backup "${1:-full}"
