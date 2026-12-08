'use strict';

(function () {
  var gate = document.getElementById('gate');
  if (!gate) return;

  var root = document.documentElement;
  var KEY = 'tv-admitted';
  var HOLD_MS = 1100;
  var RING = 295.3;

  var log = document.getElementById('gateLog');
  var seal = document.getElementById('gateSeal');
  var ring = seal.querySelector('.ring circle');
  var stamp = document.getElementById('gateStamp');
  var stampDate = document.getElementById('gateStampDate');
  var card = document.getElementById('gateCard');
  var clock = document.getElementById('gateClock');
  var skip = document.getElementById('gateSkip');
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var shut = [document.getElementById('nav'), document.getElementById('main'), document.querySelector('.footer'), document.getElementById('toTop')];

  var open = false, ready = false, done = false, clockTimer = null, lastFocus = null;
  var holdStart = 0, holdFrame = 0, holding = false;

  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function tick() {
    var d = new Date();
    clock.textContent = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function hex(buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }

  function fingerprint() {
    var bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    var grouped = function (h) { return h.slice(0, 16).match(/.{4}/g).join(' '); };
    if (crypto.subtle && crypto.subtle.digest) {
      return crypto.subtle.digest('SHA-256', bytes).then(function (d) { return grouped(hex(d)); });
    }
    return Promise.resolve(grouped(hex(bytes.buffer)));
  }

  function checks() {
    var https = location.protocol === 'https:';
    var nonced = Array.prototype.some.call(document.scripts, function (s) { return s.nonce && s.nonce.length > 0; });
    var cookieHidden = document.cookie.indexOf('session') === -1;
    var tz = '';
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}

    return fingerprint().then(function (fp) {
      return [
        ['Transport', https ? 'TLS, secure context' : (window.isSecureContext ? 'Local, secure context' : 'Plain HTTP'), https || window.isSecureContext],
        ['Script policy', nonced ? 'CSP nonce enforced' : 'No nonce found', nonced],
        ['Session cookie', cookieHidden ? 'HttpOnly, SameSite' : 'Readable by script', cookieHidden],
        ['Visitor key', 'sha256 ' + fp, true],
        ['Time zone', tz || 'Unknown', true],
        ['Clearance', 'Public, read only', true]
      ];
    });
  }

  function line(row) {
    var li = document.createElement('li');
    var k = document.createElement('span'); k.className = 'k'; k.textContent = row[0];
    var dots = document.createElement('span'); dots.className = 'lead-dots';
    var v = document.createElement('span'); v.className = 'v' + (row[2] ? '' : ' no'); v.textContent = row[1];
    li.appendChild(k); li.appendChild(dots); li.appendChild(v);
    return li;
  }

  function typeValue(el, text, cb) {
    if (reduced) { el.textContent = text; cb(); return; }
    var i = 0;
    el.textContent = '';
    (function next() {
      el.textContent = text.slice(0, ++i);
      if (i < text.length) setTimeout(next, 14);
      else cb();
    })();
  }

  function run() {
    log.textContent = '';
    checks().then(function (rows) {
      var i = 0;
      (function next() {
        if (!open) return;
        if (i >= rows.length) return arm();
        var li = line(rows[i]);
        var v = li.querySelector('.v');
        var text = v.textContent;
        v.textContent = '';
        log.appendChild(li);
        i++;
        setTimeout(function () { typeValue(v, text, function () { setTimeout(next, reduced ? 0 : 140); }); }, reduced ? 0 : 160);
      })();
    });
  }

  function arm() {
    ready = true;
    seal.disabled = false;
    seal.focus();
  }

  function setRing(p) { ring.style.strokeDashoffset = String(RING * (1 - p)); }

  function holdLoop(t) {
    if (!holding) return;
    var p = Math.min((t - holdStart) / HOLD_MS, 1);
    setRing(p);
    if (p >= 1) { holding = false; seal.classList.remove('holding'); admit(true); return; }
    holdFrame = requestAnimationFrame(holdLoop);
  }

  function startHold(e) {
    if (!ready || done) return;
    if (e) e.preventDefault();
    holding = true;
    seal.classList.add('holding');
    holdStart = performance.now();
    holdFrame = requestAnimationFrame(holdLoop);
  }

  function endHold() {
    if (!holding) return;
    holding = false;
    cancelAnimationFrame(holdFrame);
    seal.classList.remove('holding');
    ring.style.transition = 'stroke-dashoffset .35s ease-out';
    setRing(0);
    setTimeout(function () { ring.style.transition = ''; }, 360);
  }

  function admit(withStamp) {
    if (done) return;
    done = true;
    try { sessionStorage.setItem(KEY, '1'); } catch (e) {}
    setRing(1);
    var wait = 0;
    if (withStamp && !reduced) {
      var d = new Date();
      stampDate.textContent = pad(d.getDate()) + ' ' + d.toLocaleString('en-GB', { month: 'short' }).toUpperCase() + ' ' + d.getFullYear() + ' · ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
      stamp.classList.add('down');
      setTimeout(function () { card.classList.add('shake'); }, 260);
      wait = 900;
    }
    setTimeout(close, wait);
  }

  function close() {
    gate.classList.add('leaving');
    setTimeout(function () {
      root.classList.remove('gate-pending');
      gate.classList.remove('leaving');
      shut.forEach(function (el) { if (el) el.inert = false; });
      clearInterval(clockTimer);
      open = false;
      if (lastFocus && lastFocus.focus && lastFocus !== document.body) lastFocus.focus();
    }, reduced ? 0 : 700);
  }

  function start() {
    open = true; ready = false; done = false;
    seal.disabled = true;
    setRing(0);
    stamp.classList.remove('down');
    card.classList.remove('shake');
    shut.forEach(function (el) { if (el) el.inert = true; });
    tick();
    clockTimer = setInterval(tick, 1000);
    run();
  }

  seal.addEventListener('pointerdown', startHold);
  ['pointerup', 'pointerleave', 'pointercancel'].forEach(function (ev) { seal.addEventListener(ev, endHold); });
  seal.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  skip.addEventListener('click', function () { admit(false); });

  gate.addEventListener('keydown', function (e) {
    if ((e.key === 'Enter' || e.key === ' ') && ready && !done) {
      if (e.target === skip) return;
      e.preventDefault();
      admit(true);
    } else if (e.key === 'Escape') {
      admit(false);
    } else if (e.key === 'Tab') {
      var items = [skip, seal].filter(function (b) { return !b.disabled; });
      var i = items.indexOf(document.activeElement);
      e.preventDefault();
      items[(i + (e.shiftKey ? items.length - 1 : 1)) % items.length].focus();
    }
  });

  document.querySelectorAll('[data-gate-replay]').forEach(function (b) {
    b.addEventListener('click', function () {
      lastFocus = b;
      try { sessionStorage.removeItem(KEY); } catch (e) {}
      root.classList.add('gate-pending');
      start();
      card.focus();
    });
  });

  if (root.classList.contains('gate-pending')) {
    lastFocus = document.activeElement;
    start();
    card.focus();
  }
})();
