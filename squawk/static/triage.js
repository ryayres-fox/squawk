// The triage page. `DECISIONS`, `SEV`, `MARKS` and `RUN` are set by the
// line before this script, written by the server through `script_json`.
var showFiled = false,
  cur = 0,
  sel = {},
  expanded = {};

function key(d) {
  return d.scanner + '|' + d.rule
}

function visible() {
  return DECISIONS.filter(function(d) {
    return showFiled || !d.filed
  })
}

function fail(msg) {
  var m = document.getElementById('dmsg');
  m.textContent = 'Not recorded: ' + msg;
  m.style.display = 'block'
}

function post(d, st, note) {
  var body = 'run=' + encodeURIComponent(RUN) + '&scanner=' + encodeURIComponent(d.scanner) + '&rule=' + encodeURIComponent(d.rule) + '&status=' + encodeURIComponent(st) + '&note=' + encodeURIComponent(note || '') + '&ids=' + encodeURIComponent(JSON.stringify(d.ids));
  fetch('/decide', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: body
  }).then(function(r) {
    return r.json().then(function(j) {
      return [r.status, j]
    })
  }).then(function(x) {
    if (x[0] !== 200 || !x[1].ok) {
      fail((x[1] && x[1].error) || ('HTTP ' + x[0]));
      return
    }
    d.state = x[1].state;
    document.getElementById('dmsg').style.display = 'none';
    render()
  }).catch(function(e) {
    fail(String(e))
  })
}

function pill(s) {
  var c = SEV[s] || 'var(--info)';
  var soft = "color-mix(in srgb," + c + " 13%,transparent)";
  var brd = "color-mix(in srgb," + c + " 42%,transparent)";
  return "<span class='pill' style='color:" + c + ";background:" + soft + ";border-color:" + brd + "'>" + "<span class='mark' style='background:" + c + "'>" + (MARKS[s] || '?') + '</span>' + s + '</span>'
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
}

function when(at) {
  return at ? at.slice(0, 4) + '-' + at.slice(4, 6) + '-' + at.slice(6, 8) + ' ' + at.slice(9, 11) + ':' + at.slice(11, 13) + 'Z' : ''
}

function stcell(d) {
  var s = d.state || {
    status: 'open'
  };
  var t = s.status;
  if (t === 'partial') t = s.latest + ' ' + s.decided + '/' + s.total;
  var who = s.who ? "<div class='muted' style='font-size:.7rem'>" + esc(s.who) + ' · ' + esc(when(s.at)) + '</div>' : '';
  var note = s.note ? "<div class='muted' style='font-size:.7rem'>" + esc(s.note) + '</div>' : '';
  return "<span class='mono'>" + esc(t) + '</span>' + who + note
}

function render() {
  var tb = document.querySelector('#tq tbody');
  var rows = visible();
  if (cur >= rows.length) cur = rows.length ? rows.length - 1 : 0;
  tb.innerHTML = rows.map(function(d, i) {
    var mark = sel[key(d)] ? '&#9632;' : '&#9633;';
    var open = expanded[key(d)];
    var main = "<tr data-i='" + i + "' style='cursor:pointer;" + (i === cur ? 'outline:2px solid var(--accent);outline-offset:-2px' : '') + "'>" + "<td class='cbx mono' style='cursor:pointer'>" + mark + '</td>' + '<td>' + pill(d.severity) + '</td>' + "<td><b>" + (open ? '&#9660; ' : '&#9654; ') + esc(d.title) + '</b>' + "<div class='mono muted' style='font-size:.72rem'>" + esc(d.scanner) + ' · ' + esc(d.rule) + (d.filed ? ' · already filed' : '') + '</div></td>' + '<td>' + d.n + '</td>' + '<td>' + stcell(d) + '</td></tr>';
    if (!open) return main;

    function field(label, val, mono) {
      if (!val) return '';
      return "<div style='margin:.5rem 0'><div class='mono muted' " + "style='font-size:.66rem;letter-spacing:.09em;text-transform:uppercase'>" + label + "</div><div class='" + (mono ? 'mono' : '') + "' style='font-size:.85rem;max-width:96ch'>" + esc(val) + '</div></div>'
    }
    var items = (d.paths || []).map(function(p) {
      return "<div class='mono' style='font-size:.72rem'>" + esc(p) + '</div>'
    }).join('');
    if (d.n > (d.paths || []).length) items += "<div class='mono muted' " + "style='font-size:.72rem'>+" + (d.n - (d.paths || []).length) + ' more</div>';
    var body = field('What it is', d.what) + field('Recommendation', d.fix) + field('Evidence', d.evidence, true) + field('Reference', d.ref, true) + field('Where', null) + "<div style='margin:.5rem 0'>" + "<div class='mono muted' style='font-size:.66rem;letter-spacing:.09em;" + "text-transform:uppercase'>Where</div>" + items + '</div>';
    if (!d.what && !d.fix) body = "<p class='muted' style='font-size:.82rem'>" + 'This scanner supplied no description or remediation for the finding.' + '</p>' + body;
    return main + "<tr class='det'><td></td><td colspan='4' " + "style='padding-top:.2rem'>" + body + '</td></tr>'
  }).join('');
  Array.prototype.forEach.call(tb.querySelectorAll('tr[data-i]'), function(tr) {
    tr.onclick = function(ev) {
      var i = +tr.getAttribute('data-i');
      cur = i;
      var d = visible()[i];
      if (ev.target.classList.contains('cbx')) sel[key(d)] = !sel[key(d)];
      else expanded[key(d)] = !expanded[key(d)];
      render()
    }
  })
}

function mark(st) {
  var rows = visible();
  var any = false;
  rows.forEach(function(d) {
    if (sel[key(d)]) {
      post(d, st, '');
      any = true
    }
  });
  if (!any && rows[cur]) post(rows[cur], st, '');
  sel = {};
  render()
}

function note() {
  var rows = visible();
  var d = rows[cur];
  if (!d) return;
  var n = window.prompt('Why? Recorded with your name and the time.', (d.state && d.state.note) || '');
  if (n === null) return;
  var st = (d.state && d.state.status) || 'open';
  if (st === 'partial') st = d.state.latest || 'open';
  post(d, st, n)
}
document.addEventListener('keydown', function(ev) {
  if (ev.target.tagName === 'TEXTAREA' || ev.target.tagName === 'INPUT' || ev.target.tagName === 'SELECT') return;
  var rows = visible();
  if (ev.key === 'j') cur = Math.min(cur + 1, rows.length - 1);
  else if (ev.key === 'k') cur = Math.max(cur - 1, 0);
  else if (ev.key === 'x' && rows[cur]) sel[key(rows[cur])] = !sel[key(rows[cur])];
  else if (ev.key === 'a') rows.forEach(function(d) {
    if (((d.state && d.state.status) || 'open') === 'open') sel[key(d)] = true
  });
  else if (ev.key === 'r') return mark('reviewed');
  else if (ev.key === 'f') return mark('flagged');
  else if (ev.key === 's') return mark('skipped');
  else if (ev.key === 'o') return mark('open');
  else if (ev.key === 'n') {
    ev.preventDefault();
    return note()
  } else return;
  ev.preventDefault();
  render()
});
var sf = document.getElementById('showfiled');
if (sf) sf.onclick = function(e) {
  e.preventDefault();
  showFiled = !showFiled;
  sf.textContent = showFiled ? 'Hide them again' : 'Show them anyway';
  render()
};
var finBtn = document.getElementById('finish');
if (finBtn) finBtn.onclick = function() {
  var groups = {
    reviewed: [],
    flagged: [],
    skipped: [],
    partial: [],
    open: []
  };
  visible().forEach(function(d) {
    groups[(d.state && d.state.status) || 'open'].push(d)
  });
  var md = ['# Local scan report — triage of ' + RUN, ''];
  ['flagged', 'reviewed', 'skipped', 'partial', 'open'].forEach(function(g) {
    if (!groups[g].length) return;
    md.push('## ' + g + ' (' + groups[g].length + ')', '');
    groups[g].forEach(function(d) {
      var s = d.state || {};
      md.push('- **' + d.severity + '** ' + d.title + ' — ' + d.scanner + ' `' + d.rule + '` (' + d.n + ' item' + (d.n > 1 ? 's' : '') + ')' + (s.who ? ' — ' + s.status + (s.status === 'partial' ? ' ' + s.decided + '/' + s.total : '') + ' by ' + s.who + ' on ' + when(s.at) + (s.note ? ': ' + s.note : '') : ''));
      if (d.what) md.push('  - what: ' + d.what);
      if (d.fix) md.push('  - recommendation: ' + d.fix);
      d.paths.forEach(function(p) {
        md.push('  - `' + p + '`')
      })
    });
    md.push('')
  });
  var out = document.getElementById('out');
  out.style.display = 'block';
  document.getElementById('md').value = md.join('\n');
  document.getElementById('md').focus()
};
render();
