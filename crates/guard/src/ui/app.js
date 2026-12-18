// Countdown for a pending change. Everything else works without JavaScript.
(function () {
  var els = document.querySelectorAll('[data-deadline]');
  if (!els.length) return;
  function tick() {
    var now = Math.floor(Date.now() / 1000);
    els.forEach(function (el) {
      var left = parseInt(el.getAttribute('data-deadline'), 10) - now;
      if (isNaN(left)) return;
      if (left <= 0) { el.textContent = 'now (Guard is putting things back)'; return; }
      var m = Math.floor(left / 60), s = left % 60;
      el.textContent = m + ':' + (s < 10 ? '0' : '') + s;
    });
  }
  tick();
  setInterval(tick, 1000);
})();

// Copy button: copies the text of the element named in data-copy. Without JavaScript the text can still be selected by hand.
(function () {
  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    var src = document.getElementById(btn.getAttribute('data-copy'));
    var note = document.getElementById(btn.getAttribute('data-copy') + '-done');
    if (!src) return;
    function say(t) { if (note) note.textContent = t; }
    btn.addEventListener('click', function () {
      // Select the text first: if copying is blocked, it stays selected for Ctrl+C.
      var r = document.createRange();
      r.selectNodeContents(src);
      var s = window.getSelection();
      s.removeAllRanges();
      s.addRange(r);
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) {}
      if (ok) { say('Copied.'); return; }
      say('Selected. Press Ctrl+C to copy.');
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(src.textContent).then(function () { say('Copied.'); }, function () {});
      }
    });
  });
})();
