// The clock wall, on every page: ticks from the server's time.
(function() {
  var w = document.getElementById('sq-clocks');
  if (!w) return;
  var base = parseFloat(w.dataset.epoch) * 1000,
    t0 = Date.now(),
    srvZone = w.dataset.server || '',
    you = '';
  try {
    you = Intl.DateTimeFormat().resolvedOptions().timeZone || ''
  } catch (e) {}
  // The same folding as the server does, so a browser reporting Etc/UTC
  // badges the UTC clock rather than adding a second one beside it.
  if (/^(Etc\/)?(UTC|GMT|UCT|Universal|Zulu|Greenwich|GMT[+-]?0)$/.test(you)) you = 'UTC';
  var cells = [].slice.call(w.querySelectorAll('.clk[data-zone]')),
    fmt = {};

  // One formatter shape, so the browser's rendering matches the server's:
  // en-US short month (Sep, not Sept) and the zone abbreviation, which is
  // what makes a wall of clocks readable at a glance.
  function mk(z) {
    return new Intl.DateTimeFormat('en-US', {
      timeZone: z,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      weekday: 'short',
      day: '2-digit',
      month: 'short',
      timeZoneName: 'short'
    })
  }
  cells.forEach(function(c) {
    var z = c.dataset.zone;
    try {
      fmt[z] = mk(z)
    } catch (e) {}
  });
  // The reader's own zone: badge the clock that already shows it, or add one.
  // Two clocks reading the same time is what the first version got wrong.
  if (you) {
    var mine = cells.filter(function(c) {
      return c.dataset.zone === you
    })[0];
    if (!mine && fmtZone(you)) {
      mine = document.createElement('div');
      mine.className = 'clk';
      mine.dataset.zone = you;
      mine.title = you;
      // No `.dt` inside it: this clock was added by the script, so the script
      // fills the whole line, abbreviation included.
      mine.innerHTML = "<span class='zone'></span><span class='now'></span>" + "<span class='day'></span>";
      mine.querySelector('.zone').textContent = you.split('/').pop().replace(/_/g, ' ');
      w.insertBefore(mine, w.querySelector('.miss'));
      cells.push(mine)
    }
    // One mark, not two chips: where the server is also the machine reading,
    // the common case on a laptop, the wall says "server · you" once.
    if (mine) {
      mine.classList.add('here');
      var z = mine.querySelector('.zone'),
        b = z.querySelector('.who');
      if (b) {
        if (b.textContent.indexOf('you') < 0) b.textContent = b.textContent + ' · you'
      } else {
        b = document.createElement('span');
        b.className = 'who';
        b.textContent = 'you';
        z.appendChild(b)
      }
      b.classList.add('you')
    }
  }

  function fmtZone(z) {
    try {
      fmt[z] = fmt[z] || mk(z);
      return true
    } catch (e) {
      return false
    }
  }

  function tick() {
    // The server's clock, carried forward by the time spent on the page and
    // never re-read from the browser, whose clock may be the wrong one.
    var srv = new Date(base + (Date.now() - t0));
    cells.forEach(function(c) {
      var f = fmt[c.dataset.zone];
      if (!f) return;
      var parts = {};
      f.formatToParts(srv).forEach(function(p) {
        parts[p.type] = p.value
      });
      var n = c.querySelector('.now'),
        d = c.querySelector('.dt');
      if (n) n.textContent = parts.hour + ':' + parts.minute + ':' + parts.second;
      if (d) d.textContent = parts.weekday + ' ' + parts.day + ' ' + parts.month;
      if (!d && c.querySelector('.day')) c.querySelector('.day').textContent = parts.weekday + ' ' + parts.day + ' ' + parts.month + ' ' + (parts.timeZoneName || '')
    });
    var skew = Math.abs(Date.now() - srv.getTime()),
      yc = w.querySelector('.who.you');
    if (yc) {
      yc.classList.toggle('skew', skew > 120000);
      yc.title = skew > 120000 ? ('your browser and the server disagree by ' + Math.round(skew / 60000) + ' min — every timestamp in the evidence comes from the server') : 'in step with the server'
    }
  }
  tick();
  setInterval(tick, 1000);

  // The strip is one row for the five, but the server's zone and the
  // reader's can add two more, and a narrow window wraps it. A sticky element
  // below clears `--clocks-h`, so set it from the height actually drawn, now
  // and whenever the window changes, rather than trusting one number.
  function fit() {
    document.documentElement.style.setProperty('--clocks-h', w.offsetHeight + 'px')
  }
  fit();
  window.addEventListener('resize', fit);
})();
