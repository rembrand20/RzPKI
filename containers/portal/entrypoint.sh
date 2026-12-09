#!/bin/sh
set -e
D=/var/lib/rzpki
mkdir -p $D/tls $D/keys $D/provisioners $D/public $D/gnupg $D/cache
chown -R www-data:www-data $D
chmod 700 $D/keys $D/provisioners $D/gnupg
if [ ! -s $D/tls/portal.crt ] || [ ! -s $D/tls/portal.key ]; then
  echo "Tijdelijk self-signed certificaat maken voor de eerste setup"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=rzpki-setup" -keyout $D/tls/portal.key -out $D/tls/portal.crt 2>/dev/null
  chown www-data:www-data $D/tls/portal.*
  chmod 600 $D/tls/portal.key
fi
exec apache2-foreground
