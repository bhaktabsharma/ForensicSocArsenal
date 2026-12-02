// Applies the saved theme before first paint to avoid a flash.
// Kept as an external file (not inline) so the Content-Security-Policy can forbid inline scripts.
(function () {
  try {
    var raw = localStorage.getItem('dfir.prefs.v1');
    var theme = raw ? JSON.parse(raw).theme : null;
    if (theme !== 'light' && theme !== 'dark') {
      theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    }
    document.documentElement.setAttribute('data-theme', theme);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
