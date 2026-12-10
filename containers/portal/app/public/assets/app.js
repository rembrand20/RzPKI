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

  // Eenmalige download: na het versturen de pagina herladen, zodat de waarschuwing "gedownload" verschijnt
  document.querySelectorAll('form[data-reload-after-submit]').forEach(function (f) {
    f.addEventListener('submit', function () { setTimeout(function () { location.reload(); }, 2500); });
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
  var PREF = 'rzpki-download';
  document.querySelectorAll('.dl[data-dl]').forEach(function (dl) {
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
      if (pp) { pp.hidden = !(r.o.pfx && !r.o.key); }
      if (go) {
        go.disabled = !!r.err || (mode === 'bulk' && !form.querySelector('[data-pick]:checked'));
        go.textContent = r.o.key ? 'Eenmalig downloaden' : goText;
        go.className = r.o.key ? 'danger' : 'primary';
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

  // Bevestiging voor ingrijpende acties
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) { if (!confirm(f.getAttribute('data-confirm'))) { ev.preventDefault(); } });
  });
})();
