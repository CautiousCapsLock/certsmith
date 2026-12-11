// Applies the colour theme chosen on the Settings page before the page is drawn, so there is no flash
// of the wrong colours. The choice is kept in this browser only; "system" (no value) follows the
// operating system, and keeps following it if it changes while the page is open.
//
// <html data-theme="light|dark"> records the choice; the class "dark" says which colours are in use.
(function () {
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function choice() {
    try {
      var t = localStorage.getItem('certsmith.theme');
      return t === 'light' || t === 'dark' ? t : 'system';
    } catch (e) { return 'system'; }
  }
  function apply() {
    var t = choice(), root = document.documentElement;
    if (t === 'system') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', t);
    var dark = t === 'dark' || (t === 'system' && !!media && media.matches);
    root.classList.toggle('dark', dark);
  }
  apply();
  if (media && media.addEventListener) media.addEventListener('change', apply);
  window.addEventListener('storage', function (e) { if (e.key === 'certsmith.theme') apply(); });
  window.certsmithApplyTheme = apply;
})();
