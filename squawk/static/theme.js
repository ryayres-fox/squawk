// The light and dark switch, on every page. It runs as the page loads, so
// the saved theme is set before the reader sees the other one.
function sqTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  var l = document.getElementById('t-light'),
    d = document.getElementById('t-dark');
  if (l) l.classList.toggle('sel', t === 'light');
  if (d) d.classList.toggle('sel', t === 'dark');
  try {
    localStorage.setItem('squawk-theme', t)
  } catch (e) {}
}
(function() {
  var v;
  try {
    v = localStorage.getItem('squawk-theme')
  } catch (e) {}
  var t = v || (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light');
  sqTheme(t)
})();
