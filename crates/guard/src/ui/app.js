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
