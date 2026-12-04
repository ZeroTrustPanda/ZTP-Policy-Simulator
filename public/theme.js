// Toolkit theme, shared by every tool (same-origin localStorage): 'system' (default), 'light' or 'dark'.
// Loaded in <head> before the styles render, so the page never flashes the wrong theme. Pages listen for the
// 'ztp-theme' event to redraw anything that reads colors at render time (charts).
(function () {
  var KEY = 'ztp.theme';
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
  function pref() { try { return localStorage.getItem(KEY) || 'system'; } catch (e) { return 'system'; } }
  function resolve(p) { return p === 'light' || p === 'dark' ? p : mq && mq.matches ? 'light' : 'dark'; }
  function apply() {
    var p = pref(), t = resolve(p), el = document.documentElement;
    if (el.dataset.theme === t && el.dataset.themePref === p) return;
    el.dataset.theme = t;
    el.dataset.themePref = p;
    try { document.dispatchEvent(new CustomEvent('ztp-theme', { detail: { theme: t, pref: p } })); } catch (e) { /* old browser */ }
  }
  window.ZTPTheme = {
    get: pref,
    resolved: function () { return resolve(pref()); },
    set: function (p) { try { localStorage.setItem(KEY, p); } catch (e) { /* storage blocked */ } apply(); },
    next: function () { var order = ['system', 'light', 'dark']; return order[(order.indexOf(pref()) + 1) % order.length]; },
  };
  apply();
  // Other tabs and the embedded tools (iframes) follow a change made anywhere.
  window.addEventListener('storage', function (e) { if (e.key === KEY) apply(); });
  if (mq && mq.addEventListener) mq.addEventListener('change', apply);
})();
