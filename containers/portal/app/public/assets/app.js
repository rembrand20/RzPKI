// RzPKI - kleine scripts (geen externe bibliotheken; CSP: script-src 'self')
(function () {
  'use strict';

  // Voortgang van een achtergrondtaak (root aan/uit)
  var job = document.getElementById('job');
  if (job) {
    var id = job.getAttribute('data-job'), next = job.getAttribute('data-next') || '/pki';
    var $ = function (x) { return document.getElementById(x); };
    var render = function (d) {
      $('job-title').textContent = d.title || 'Bezig…';
      document.title = (d.done ? '' : d.percent + '% · ') + (d.title || 'RzPKI');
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

  // Bevestiging voor ingrijpende acties
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (ev) { if (!confirm(f.getAttribute('data-confirm'))) { ev.preventDefault(); } });
  });
})();
