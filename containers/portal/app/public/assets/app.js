// Rz//PKI - kleine scripts (geen externe bibliotheken; CSP: script-src 'self')
(function () {
  'use strict';

  // Voortgang van een achtergrondtaak (root aan/uit)
  var job = document.getElementById('job');
  if (job) {
    var id = job.getAttribute('data-job'), next = job.getAttribute('data-next') || '/pki';
    var $ = function (x) { return document.getElementById(x); };
    var render = function (d) {
      $('job-title').textContent = d.title || 'Bezig…';
      document.title = (d.done ? '' : d.percent + '% · ') + (d.title || 'Rz//PKI');
      var pct = d.done && !d.error ? 100 : Math.max(3, d.percent || 0);
      $('job-bar').style.width = pct + '%';
      $('job-bar').className = 'bar' + (d.error ? ' err' : (d.done ? ' ok' : ''));
      $('job-pct').textContent = (d.done && !d.error ? 100 : d.percent || 0) + '%';
      $('job-time').textContent = (d.elapsed || 0) + ' s';
      var ol = $('job-steps');
      ol.textContent = '';
      (d.steps || []).forEach(function (s, i) {
        var li = document.createElement('li');
        var state = i < d.current || (d.done && !d.error) ? 'done' : (i === d.current ? (d.error ? 'fail' : 'active') : '');
        li.className = state;
        li.textContent = s;
        ol.appendChild(li);
      });
      if (d.error) {
        $('job-error').hidden = false;
        $('job-error').textContent = 'Mislukt: ' + d.error;
      }
      if (d.done) {
        $('job-back').hidden = false;
        if (!d.error) { setTimeout(function () { location.href = next; }, 1200); }
      }
    };
    var poll = function () {
      fetch('/pki/job/' + id + '/status', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (d) { render(d); if (!d.done) { setTimeout(poll, 600); } })
        .catch(function () { setTimeout(poll, 1500); });
    };
    poll();
  }

  // Onderhoudspagina (update of herstel): volgen tot het portal weer klaar is
  var maint = document.getElementById('maint');
  if (maint) {
    var mj = maint.getAttribute('data-job'), mnext = maint.getAttribute('data-next') || '/';
    var m$ = function (x) { return document.getElementById(x); };
    var seenActive = false, misses = 0;
    var mpoll = function () {
      fetch('/maintenance/status' + (mj ? '?job=' + mj : ''), { cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          misses = 0;
          if (d.title) { m$('m-title').textContent = d.title; }
          if (d.steps) {
            var cur = d.steps[Math.min(d.current, d.steps.length - 1)] || '';
            m$('m-step').textContent = d.done ? (d.error ? 'Mislukt' : 'Klaar' + (d.steps.length > 5 ? ': ' + d.steps[d.steps.length - 1].replace(/^Klaar: /, '') : '')) : 'Stap ' + (d.current + 1) + ' van 5: ' + cur;
            m$('m-bar').style.width = (d.done && !d.error ? 100 : Math.max(5, d.percent || 0)) + '%';
            if (d.error) { m$('m-error').hidden = false; m$('m-error').textContent = d.error; m$('m-bar').className = 'bar err'; }
          } else if (d.step || d.msg) {
            m$('m-step').textContent = d.state === 'running' ? d.step : d.msg;
          }
          if (d.active) { seenActive = true; }
          var finished = d.steps ? d.done : !d.active;
          if (finished) {
            m$('m-next').hidden = false;
            if (!d.error && !(d.state === 'failed' || d.state === 'rolled_back')) { m$('m-bar').className = 'bar ok'; m$('m-bar').style.width = '100%'; setTimeout(function () { location.href = mnext; }, 2500); }
            return;
          }
          setTimeout(mpoll, 2000);
        })
        .catch(function () { misses++; m$('m-step').textContent = 'Het portal herstart even…'; setTimeout(mpoll, 3000); });
    };
    mpoll();
  }

  // Live status van een update/backup-opdracht: herladen zodra hij klaar is
  var live = document.getElementById('ops-live');
  if (live && live.getAttribute('data-running') === '1') {
    var lpoll = function () {
      fetch('/ops/status', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { if (!r.ok || r.redirected) { throw new Error('weg'); } return r.json(); })
        .then(function (d) {
          if (d.maintenance) { location.href = '/maintenance'; return; }
          var st = d.status || {};
          var el = document.getElementById('ops-step');
          if (el) { el.textContent = st.state === 'running' ? st.step : (d.pending ? 'Wordt gestart…' : st.msg); }
          var lg = document.getElementById('ops-log');
          if (lg && d.log) { lg.textContent = d.log; lg.scrollTop = lg.scrollHeight; }
          if (st.state !== 'running' && !d.pending) { location.href = location.pathname + '?log=' + encodeURIComponent(st.id || '') + '#ops-live'; return; }
          setTimeout(lpoll, 2000);
        })
        .catch(function () { setTimeout(function () { location.href = '/maintenance'; }, 1500); });
    };
    setTimeout(lpoll, 1500);
  }

  // Backup-doellocatie: alleen de velden van het gekozen type tonen
  var tsel = document.querySelector('[data-target-type]');
  if (tsel) {
    var tsync = function () {
      document.querySelectorAll('[data-target-form] [data-for]').forEach(function (el) {
        var on = el.getAttribute('data-for').split(' ').indexOf(tsel.value) >= 0;
        el.hidden = !on;
        el.querySelectorAll('input,select').forEach(function (i) { i.disabled = !on; });
      });
    };
    tsel.addEventListener('change', tsync);
    tsync();
  }

  // Keuze die direct het formulier verstuurt (templatekeuze bij aanvragen)
  document.querySelectorAll('[data-autosubmit]').forEach(function (i) {
    i.addEventListener('change', function () { i.form.submit(); });
  });

  // "Terug"-links (CSP staat geen javascript:-links toe)
  document.querySelectorAll('a[data-back]').forEach(function (a) {
    a.addEventListener('click', function (ev) { if (history.length > 1) { ev.preventDefault(); history.back(); } });
  });

  // Waarschuwen als je de instellingen verlaat zonder op te slaan
  document.querySelectorAll('form[data-dirty-warn]').forEach(function (f) {
    var dirty = false;
    f.addEventListener('input', function () { dirty = true; });
    f.addEventListener('change', function () { dirty = true; });
    f.addEventListener('submit', function () { dirty = false; });
    window.addEventListener('beforeunload', function (ev) { if (dirty) { ev.preventDefault(); ev.returnValue = ''; } });
  });

  // Downloadpaneel met schuifjes: lijst "Je krijgt" bijwerken, keuze onthouden, regels controleren
  document.querySelectorAll('.dl[data-dl]').forEach(function (dl) {
    var PREF = dl.getAttribute('data-pref') || 'rzpki-download';
    var mode = dl.getAttribute('data-dl'), name = dl.getAttribute('data-name'), hasKey = dl.getAttribute('data-key') === '1';
    var form = dl.closest('form'), go = form.querySelector('[data-dl-go]'), goText = go ? go.textContent : '';
    var box = function (k) { return dl.querySelector('[data-k="' + k + '"]'); };
    var on = function (k) { var b = box(k); return !!b && (b.type === 'checkbox' ? b.checked : b.value === '1'); };
    try {
      var saved = JSON.parse(localStorage.getItem(PREF) || '{}');
      if ((saved.crt || saved.ica || saved.root) && (saved.pem || saved.pfx || saved.der)) {
        ['crt', 'ica', 'root', 'pem', 'pfx', 'der', 'merge'].forEach(function (k) { if (k in saved && box(k)) { box(k).checked = !!saved[k]; } });
      }
    } catch (e) { /* geen opslag */ }

    var files = function () {
      var o = {}, f = [];
      ['crt', 'ica', 'root', 'key', 'pem', 'pfx', 'der', 'merge', 'keyenc'].forEach(function (k) { o[k] = on(k); });
      var sel = [];
      if (o.crt) { sel.push(['crt', name, 'certificaat']); }
      if (o.ica) { sel.push(['ica', 'intermediate-ca', 'intermediate']); }
      if (o.root) { sel.push(['root', 'root-ca', 'root']); }
      if (o.pem) {
        if (o.merge && sel.length > 1) {
          f.push([o.crt ? name + '.fullchain.pem' : 'chain.pem', sel.map(function (x) { return x[2]; }).join(' + ')]);
        } else {
          sel.forEach(function (x) { f.push([x[1] + (x[0] === 'crt' ? '.crt.pem' : '.pem'), x[2]]); });
        }
        if (o.key) { f.push([name + '.key.pem', o.keyenc ? 'privésleutel (versleuteld)' : 'privésleutel', 'k']); }
      }
      if (o.pfx) {
        var inside = sel.map(function (x) { return x[2]; });
        if (o.key) { inside.splice(1, 0, 'sleutel'); }
        if (sel.length) { f.push([(o.crt ? name : 'ca-certificaten') + '.pfx', inside.join(' + ')]); }
      }
      if (o.der) { sel.forEach(function (x) { f.push([x[1] + '.cer', x[2] + ' (DER)']); }); }
      var err = '';
      if (!o.crt && !o.ica && !o.root && !o.key) { err = 'Kies minstens één onderdeel.'; }
      else if (!o.pem && !o.pfx && !o.der) { err = 'Kies minstens één formaat.'; }
      else if (o.key && !o.pem && !o.pfx) { err = 'De privésleutel kan alleen als PEM of in een PFX.'; }
      else if (o.key && o.pfx && !o.crt) { err = 'Een PFX met sleutel heeft ook het certificaat nodig.'; }
      return { o: o, f: f, err: err };
    };

    var render = function () {
      var ke = dl.querySelector('[data-keyenc]');
      if (ke) { ke.style.visibility = on('pem') ? '' : 'hidden'; if (!on('pem')) { box('keyenc').value = '0'; } }
      var r = files(), ul = dl.querySelector('[data-files]'), zip = mode === 'bulk' || r.f.length > 1;
      ul.textContent = '';
      var add = function (text, cls, tag) {
        var li = document.createElement('li'); li.className = cls || ''; li.textContent = text;
        if (tag) { var t = document.createElement('span'); t.className = 'tag'; t.textContent = tag; li.appendChild(t); }
        ul.appendChild(li);
      };
      if (zip && r.f.length) { add(mode === 'bulk' ? 'rzpki-certificaten.zip' : name + '.zip', 'z', mode === 'bulk' ? 'één map per certificaat' : ''); }
      if (mode === 'bulk' && r.f.length) { add('<naam>/', 'in d'); }
      r.f.forEach(function (x) { add(x[0], (x[2] || '') + (zip ? (mode === 'bulk' ? ' in2' : ' in') : ''), x[1]); });
      if (zip && r.f.length) { add('LEESMIJ.txt', zip ? 'in' : '', 'uitleg per bestand'); }
      var e = dl.querySelector('[data-dl-err]'); e.hidden = !r.err; e.textContent = r.err;
      var kb = dl.querySelector('[data-keybox]'), pp = dl.querySelector('[data-pfxpw]');
      if (kb) {
        kb.hidden = !r.o.key;
        kb.querySelectorAll('input').forEach(function (i) { i.required = r.o.key; });
      }
      if (pp) {
        // Met sleutel: wachtwoord verplicht voor de PFX en/of de versleutelde sleutel
        var need = r.o.key && (r.o.pfx || r.o.keyenc), pi = pp.querySelector('input'), h = pp.querySelector('[data-pwhint]');
        pp.hidden = !(r.o.pfx || (r.o.key && r.o.keyenc));
        pi.required = need && !pp.hidden;
        pi.minLength = need ? 8 : 0;
        pp.querySelector('[data-pwlabel]').textContent = r.o.key && r.o.keyenc && !r.o.pfx ? 'Wachtwoord sleutelbestand'
          : (r.o.key && r.o.keyenc ? 'Wachtwoord PFX en sleutelbestand' : 'PFX-wachtwoord');
        h.textContent = h.getAttribute(need ? 'data-req' : 'data-opt');
      }
      if (go) {
        go.disabled = !!r.err || (mode === 'bulk' && !form.querySelector('[data-pick]:checked'));
        go.textContent = r.o.key ? goText.replace(/^Downloaden/, 'Downloaden met sleutel') : goText;
      }
      ul.hidden = !r.f.length;
      if (!r.err) try {
        var keep = {};
        ['crt', 'ica', 'root', 'pem', 'pfx', 'der', 'merge'].forEach(function (k) { keep[k] = r.o[k]; });
        localStorage.setItem(PREF, JSON.stringify(keep));
      } catch (e2) { /* geen opslag */ }
    };
    dl.addEventListener('change', render);
    form.addEventListener('submit', function (ev) { if (files().err) { ev.preventDefault(); } });
    dl.render = render;
    render();
  });

  // Certificatenlijst: meerdere selecteren
  document.querySelectorAll('form[data-bulk]').forEach(function (f) {
    var bar = f.querySelector('[data-bulkbar]'), all = f.querySelector('[data-check-all]');
    var picks = function () { return f.querySelectorAll('[data-pick]'); };
    var upd = function () {
      var n = f.querySelectorAll('[data-pick]:checked').length;
      bar.hidden = n === 0;
      f.querySelector('[data-count]').textContent = n;
      picks().forEach(function (p) { p.closest('tr').classList.toggle('sel', p.checked); });
      if (all) { all.checked = n > 0 && n === picks().length; all.indeterminate = n > 0 && n < picks().length; }
      var dl = f.querySelector('.dl'); if (dl && dl.render) { dl.render(); }
    };
    if (all) { all.addEventListener('change', function () { picks().forEach(function (p) { p.checked = all.checked; }); upd(); }); }
    picks().forEach(function (p) { p.addEventListener('change', upd); });
    upd();
  });

  // Thema: Auto / Licht / Donker
  var setTheme = function (t) {
    try { if (t === 'auto') { localStorage.removeItem('rzpki-theme'); } else { localStorage.setItem('rzpki-theme', t); } } catch (e) { /* geen opslag */ }
    if (t === 'auto') { document.documentElement.removeAttribute('data-theme'); } else { document.documentElement.setAttribute('data-theme', t); }
    document.querySelectorAll('[data-theme-set]').forEach(function (b) {
      var on = b.getAttribute('data-theme-set') === t;
      b.classList.toggle('on', on); b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  };
  setTheme(document.documentElement.getAttribute('data-theme') || 'auto');
  document.querySelectorAll('[data-theme-set]').forEach(function (b) {
    b.addEventListener('click', function () { setTheme(b.getAttribute('data-theme-set')); });
  });

  // ---- Passkeys (WebAuthn)
  var b64u = {
    enc: function (buf) {
      var s = '', b = new Uint8Array(buf);
      for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    dec: function (str) {
      var s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
      var b = new Uint8Array(s.length);
      for (var i = 0; i < s.length; i++) { b[i] = s.charCodeAt(i); }
      return b.buffer;
    }
  };
  var pkSupported = !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
  var csrfToken = function () { var t = document.querySelector('input[name=_token]'); return t ? t.value : ''; };
  var pkError = function (scope, msg) {
    var el = (scope.parentNode || document).querySelector('.pk-err');
    if (el) { el.textContent = msg; el.hidden = !msg; }
  };
  var pkMsg = function (e) {
    if (e && e.name === 'NotAllowedError') { return 'Geannuleerd of verlopen. Probeer het opnieuw.'; }
    if (e && e.name === 'InvalidStateError') { return 'Deze passkey staat al bij je account.'; }
    if (e && e.name === 'SecurityError') { return 'Passkeys werken alleen via https op de juiste naam van het portal.'; }
    return (e && e.message) || 'Er ging iets mis.';
  };
  var postForm = function (url, data) {
    var body = new URLSearchParams();
    body.append('_token', csrfToken());
    Object.keys(data).forEach(function (k) { body.append(k, data[k]); });
    return fetch(url, { method: 'POST', credentials: 'same-origin', body: body })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok || j.error) { throw new Error(j.error || ('Fout ' + r.status)); } return j; }); });
  };
  var getJson = function (url) {
    return fetch(url, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok || j.error) { throw new Error(j.error || ('Fout ' + r.status)); } return j; }); });
  };

  document.querySelectorAll('[data-passkey-login]').forEach(function (btn) {
    if (!pkSupported) { return; }
    btn.hidden = false;
    btn.addEventListener('click', function () {
      pkError(btn, ''); btn.disabled = true;
      getJson('/webauthn/login').then(function (o) {
        return navigator.credentials.get({ publicKey: {
          challenge: b64u.dec(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: o.userVerification,
          allowCredentials: (o.allowCredentials || []).map(function (c) { return { type: 'public-key', id: b64u.dec(c.id) }; })
        } });
      }).then(function (cred) {
        return postForm('/webauthn/login', {
          id: b64u.enc(cred.rawId), clientDataJSON: b64u.enc(cred.response.clientDataJSON),
          authenticatorData: b64u.enc(cred.response.authenticatorData), signature: b64u.enc(cred.response.signature),
          next: btn.getAttribute('data-next') || '/'
        });
      }).then(function (j) { location.href = j.next || '/'; })
        .catch(function (e) { pkError(btn, pkMsg(e)); btn.disabled = false; });
    });
  });

  document.querySelectorAll('form[data-passkey-register]').forEach(function (f) {
    if (!pkSupported) {
      f.hidden = true;
      var ns = f.parentNode.querySelector('.pk-nosupport'); if (ns) { ns.hidden = false; }
      return;
    }
    f.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var btn = f.querySelector('button'); btn.disabled = true; pkError(f, '');
      getJson('/webauthn/register').then(function (o) {
        return navigator.credentials.create({ publicKey: {
          challenge: b64u.dec(o.challenge), rp: o.rp,
          user: { id: b64u.dec(o.user.id), name: o.user.name, displayName: o.user.displayName },
          pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection,
          attestation: o.attestation, timeout: o.timeout,
          excludeCredentials: (o.excludeCredentials || []).map(function (c) { return { type: 'public-key', id: b64u.dec(c.id) }; })
        } });
      }).then(function (cred) {
        return postForm('/webauthn/register', {
          name: f.querySelector('[name=name]').value,
          clientDataJSON: b64u.enc(cred.response.clientDataJSON),
          attestationObject: b64u.enc(cred.response.attestationObject)
        });
      }).then(function (j) { location.href = j.next || '/account'; })
        .catch(function (e) { pkError(f, pkMsg(e)); btn.disabled = false; });
    });
  });

  // Kopiëren / opslaan / afdrukken (herstelcodes, TOTP-sleutel)
  var textOf = function (id) {
    var el = document.getElementById(id);
    if (!el) { return ''; }
    if (el.tagName === 'TEXTAREA') { return el.value; }
    if (el.tagName === 'PRE') { return el.textContent; }
    var items = el.querySelectorAll('li');
    return items.length ? Array.prototype.map.call(items, function (li) { return li.textContent.trim(); }).join('\n') : el.textContent.replace(/\s+/g, '');
  };
  // root-passphrase opgesplitst (Shamir): bij elk passphrase-veld kun je ook de delen plakken
  document.querySelectorAll('form input[name=passphrase]').forEach(function (pw) {
    var f = pw.form;
    if (f.querySelector('[name=passphrase2]') || f.querySelector('[name=passphrase_shares]')) { return; }
    var d = document.createElement('details');
    d.className = 'shares';
    d.innerHTML = '<summary class="small">Passphrase opgesplitst? Plak de delen</summary>'
      + '<textarea name="passphrase_shares" class="mono" rows="3" placeholder="RZPKI-SSS1-… (één deel per regel)"></textarea>';
    var box = pw.closest('.row') || pw.parentNode;
    box.parentNode.insertBefore(d, box.nextSibling);
    var ta = d.querySelector('textarea');
    ta.addEventListener('input', function () {
      var on = ta.value.trim() !== '';
      pw.required = !on; pw.disabled = on;
    });
  });
  // pop-ups: <button data-open-dialog="id"> opent <dialog id>; data-close-dialog sluit; data-open op de dialog opent direct
  document.querySelectorAll('[data-open-dialog]').forEach(function (b) {
    b.addEventListener('click', function () {
      var d = document.getElementById(b.getAttribute('data-open-dialog'));
      if (d && d.showModal) { d.showModal(); }
    });
  });
  document.querySelectorAll('dialog [data-close-dialog]').forEach(function (b) {
    b.addEventListener('click', function () { b.closest('dialog').close(); });
  });
  document.querySelectorAll('dialog[data-open]').forEach(function (d) { if (d.showModal) { d.showModal(); } });
  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var t = textOf(b.getAttribute('data-copy')), label = b.textContent;
      var done = function () { b.textContent = 'Gekopieerd ✓'; setTimeout(function () { b.textContent = label; }, 1500); };
      if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(t).then(done); }
      else { var ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); done(); }
    });
  });
  document.querySelectorAll('[data-save-codes]').forEach(function (b) {
    b.addEventListener('click', function () {
      var t = 'Rz//PKI herstelcodes (' + location.hostname + ')\r\nElke code werkt een keer.\r\n\r\n' + textOf(b.getAttribute('data-save-codes')).replace(/\n/g, '\r\n') + '\r\n';
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([t], { type: 'text/plain' }));
      a.download = b.getAttribute('data-file') || 'herstelcodes.txt';
      document.body.appendChild(a); a.click(); a.remove();
    });
  });
  // Tekst uit een element als bestand opslaan (kluissleutel); de sleutel staat alleen in deze pagina
  document.querySelectorAll('[data-save-text]').forEach(function (b) {
    b.addEventListener('click', function () {
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([document.getElementById(b.getAttribute('data-save-text')).value], { type: 'application/x-pem-file' }));
      a.download = b.getAttribute('data-file') || 'sleutel.key';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
  });
  document.querySelectorAll('[data-print]').forEach(function (b) { b.addEventListener('click', function () { window.print(); }); });

  // Bevestiging voor ingrijpende acties
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) { if (!confirm(f.getAttribute('data-confirm'))) { ev.preventDefault(); } });
  });
  // SMTP: poort meenemen bij wisselen van beveiliging, en waarschuwen bij een vreemde combinatie
  (function () {
    var sec = document.querySelector('select[name=smtp_security]'), port = document.querySelector('input[name=smtp_port]');
    var warn = document.getElementById('smtp-portwarn');
    if (!sec || !port || !warn) { return; }
    var def = { tls: 465, starttls: 587, none: 25 };
    var check = function () {
      var p = parseInt(port.value, 10), s = sec.value, t = '';
      if (s === 'tls' && (p === 25 || p === 587)) { t = 'Poort ' + p + ' gebruikt normaal STARTTLS, niet TLS/SSL. Kies STARTTLS, of poort 465 bij TLS/SSL.'; }
      else if (s === 'starttls' && p === 465) { t = 'Poort 465 gebruikt normaal TLS/SSL (direct versleuteld), niet STARTTLS. Kies TLS/SSL, of poort 587 bij STARTTLS.'; }
      else if (s === 'none' && (p === 465 || p === 587)) { t = 'Poort ' + p + ' vraagt normaal om versleuteling; zonder beveiliging weigert de server vaak het inloggen.'; }
      warn.textContent = t; warn.hidden = t === '';
    };
    sec.addEventListener('change', function () {
      var p = parseInt(port.value, 10);
      if (!p || p === 25 || p === 465 || p === 587) { port.value = def[sec.value] || p; }
      check();
    });
    port.addEventListener('input', check);
  })();
  // Netwerkscan: voortgang tonen en de pagina verversen als de scan klaar is
  (function () {
    var box = document.querySelector('[data-scan-running]');
    if (!box || box.getAttribute('data-scan-running') !== '1') { return; }
    var bar = box.querySelector('[data-scan-bar]'), txt = box.querySelector('[data-scan-text]');
    var tick = function () {
      fetch('/network/status', { credentials: 'same-origin', cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (j) {
        if (j.total) { bar.style.width = Math.round(100 * j.done / j.total) + '%'; txt.textContent = j.done + ' van ' + j.total + ' · ' + j.found + ' gevonden'; }
        if (j.running) { setTimeout(tick, 1500); } else { location.reload(); }
      }).catch(function () { setTimeout(tick, 4000); });
    };
    setTimeout(tick, 1000);
  })();
  // Installatiehulp: paneel van het gekozen apparaat tonen
  document.querySelectorAll('select[data-deploy]').forEach(function (sel) {
    var box = sel.closest('details') || document;
    sel.addEventListener('change', function () {
      box.querySelectorAll('[data-deploy-panel]').forEach(function (p) { p.hidden = p.getAttribute('data-deploy-panel') !== sel.value; });
    });
  });
  // ---- voorbeeld van de aanvraag (CSR of sleutel van het portal) terwijl je invult
  document.querySelectorAll('form[data-preview]').forEach(function (form) {
    var url = form.getAttribute('data-preview'), seq = 0, timer = null, result = {};
    var btn = form.querySelector('[data-pv-submit]'), blocked = form.querySelector('[data-pv-blocked]');
    var mode = function () {
      var r = form.querySelector('input[name=mode]:checked');
      if (r) { return r.value; }
      return form.querySelector('[data-pv="csr"]') ? 'csr' : 'generate';
    };
    var gate = function () {
      var bad = (result[mode()] || 0) > 0;
      if (btn) { btn.disabled = bad; }
      if (blocked) { blocked.hidden = !bad; }
    };
    var run = function () {
      var m = mode(), box = form.querySelector('[data-pv="' + m + '"]');
      if (!box) { return; }
      var body = new URLSearchParams(), n = ++seq;
      ['_token', 'template', 'days', 'cn', 'sans', 'key_type', 'csr'].forEach(function (k) {
        var el = form.querySelector('[name="' + k + '"]');
        if (el) { body.append(k, el.value); }
      });
      body.append('mode', m);
      box.classList.add('busy');
      fetch(url, { method: 'POST', credentials: 'same-origin', body: body })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          if (n !== seq) { return; }
          box.classList.remove('busy');
          if (j.error) { box.hidden = true; result[m] = 0; gate(); return; }
          box.innerHTML = j.html || '';
          box.hidden = !j.html;
          result[m] = j.state === 'empty' ? 0 : j.errors;
          gate();
        })
        .catch(function () { if (n === seq) { box.classList.remove('busy'); result[m] = 0; gate(); } });
    };
    var later = function () { clearTimeout(timer); timer = setTimeout(run, 400); };
    form.addEventListener('input', function (ev) { if (ev.target.name !== 'note') { later(); } });
    form.addEventListener('change', function (ev) {
      if (ev.target.name === 'csr_file' && ev.target.files && ev.target.files[0]) {
        var f = ev.target.files[0], ta = form.querySelector('textarea[name=csr]');
        if (f.size > 65536) { return; }
        var rd = new FileReader();
        rd.onload = function () { ta.value = String(rd.result); ev.target.value = ''; run(); };
        rd.readAsText(f);
        return;
      }
      if (ev.target.name === 'mode') { gate(); run(); return; }
      if (ev.target.name !== 'note') { later(); }
    });
    run();
  });
})();
