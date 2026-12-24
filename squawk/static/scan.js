// The scan page: the "other target" box, and the recent-target chips.
function syncOther(s) {
  var o = s.parentNode.querySelector('input[name=target_other]');
  if (!o) return;
  var other = s.value === '__other__';
  o.hidden = !other;
  if (other && document.activeElement === s) o.focus()
}
Array.prototype.forEach.call(document.querySelectorAll('select[name=target]'), syncOther);
document.addEventListener('change', function(ev) {
  var s = ev.target;
  if (s && s.matches && s.matches('select[name=target]')) syncOther(s)
});
document.addEventListener('click', function(ev) {
  var b = ev.target.closest && ev.target.closest('.chip');
  if (!b || b.disabled) return;
  var sc = b.getAttribute('data-scope'),
    t = b.getAttribute('data-target');
  var scopes = (sc === 'repo' || sc === 'dir') ? ['repo', 'dir'] : [sc];
  Array.prototype.forEach.call(document.querySelectorAll('select[name=target],input[name=target]'), function(el) {
    if (scopes.indexOf(el.getAttribute('data-scope')) < 0) return;
    if (el.tagName === 'SELECT') {
      var have = false;
      Array.prototype.forEach.call(el.options, function(op) {
        if (op.value === t) have = true
      });
      if (!have) {
        var op = document.createElement('option');
        op.value = t;
        op.textContent = t;
        el.insertBefore(op, el.querySelector('option[value=__other__]'))
      }
      el.value = t;
      syncOther(el)
    } else {
      el.value = t
    }
    el.style.outline = '2px solid var(--accent)';
    setTimeout(function() {
      el.style.outline = ''
    }, 900)
  })
});
