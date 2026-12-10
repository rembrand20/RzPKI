// Rz//PKI - thema vóór het tekenen zetten (geen flits): auto (systeem), licht of donker
(function () {
  try {
    var t = localStorage.getItem('rzpki-theme');
    if (t === 'light' || t === 'dark') { document.documentElement.setAttribute('data-theme', t); }
  } catch (e) { /* geen opslag */ }
})();
