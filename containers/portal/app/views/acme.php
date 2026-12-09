<?php namespace RzPKI; $title = 'ACME & CLI'; $f = e($s['fqdn']); $dir = "https://$f:9000/acme/acme/directory"; ?>
<h1>ACME &amp; CLI</h1>
<div class="card">
  <h2>Stap 0 — vertrouw de root</h2>
  <p>Elk apparaat moet de root CA vertrouwen: <a href="/ca/root.crt">root.crt</a> · <a href="/ca/root.pem">root.pem</a> · <a href="/ca/chain.pem">chain.pem</a></p>
<pre># Rocky / RHEL
curl -o /etc/pki/ca-trust/source/anchors/rzpki-root.crt http://<?= $f ?>/ca/root.pem && update-ca-trust
# Debian / Ubuntu / Proxmox
curl -o /usr/local/share/ca-certificates/rzpki-root.crt http://<?= $f ?>/ca/root.pem && update-ca-certificates
# Windows (admin PowerShell)
Invoke-WebRequest http://<?= $f ?>/ca/root.crt -OutFile rzpki-root.crt; certutil -addstore Root rzpki-root.crt</pre>
  <p class="small mute">Controleer de SHA-256 fingerprint met die op de PKI-pagina.</p>
</div>
<div class="card">
  <h2>ACME (automatisch, geen goedkeuring)</h2>
  <p>Directory-URL: <span class="mono"><?= $dir ?></span> · certificaten zijn <?= (int)$s['acme_days'] ?> dagen geldig.</p>
  <h3>certbot</h3>
<pre>certbot certonly --standalone --server <?= $dir ?> -d host.<?= e(preg_replace('/^[^.]+\./', '', $s['fqdn'])) ?> \
  --agree-tos -m you@example.nl</pre>
  <h3>acme.sh</h3>
<pre>acme.sh --issue --standalone --server <?= $dir ?> -d host.example --ca-bundle /etc/pki/ca-trust/source/anchors/rzpki-root.crt</pre>
  <h3>Proxmox VE</h3>
<pre>pvenode acme account register rzpki you@example.nl --directory <?= $dir ?>
pvenode config set --acme domains=pve.example
pvenode acme cert order</pre>
  <h3>Caddy</h3>
<pre>{ acme_ca <?= $dir ?>
  acme_ca_root /etc/ssl/rzpki-root.pem }</pre>
  <h3>Home Assistant</h3>
  <p class="small">Gebruik de add-on <i>Let's Encrypt</i> niet (die ondersteunt geen eigen CA); zet NGINX/Caddy voor HA, of vraag een webcertificaat aan via het portal/CLI en zet <span class="mono">ssl_certificate</span>/<span class="mono">ssl_key</span> in <span class="mono">configuration.yaml</span>.</p>
</div>
<div class="card">
  <h2>rzpki CLI (Linux &amp; Windows)</h2>
  <p>Vraag certificaten aan vanaf een server. Maak eerst een <a href="/tokens">API-token</a> en download de <a href="/downloads">CLI</a>.</p>
<pre># Linux
rzpki config --server https://<?= $f ?> --token rzp_...
rzpki trust                                     # root CA installeren
rzpki request --type web --cn nas.example --san nas.example,192.168.2.10 --out /etc/ssl/nas --wait
rzpki fetch 42 --out /etc/ssl/nas               # later ophalen na goedkeuring

# Windows (admin PowerShell) — sleutel wordt in de Windows-certstore gemaakt
rzpki.exe config --server https://<?= $f ?> --token rzp_...
rzpki.exe trust
rzpki.exe request --type web --cn iis01.example --san iis01.example --store --wait
rzpki.exe request --type code --cn "Rehman Code Signing" --san rehman@example.nl --store --user --wait</pre>
</div>
