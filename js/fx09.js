(function () {
  'use strict';
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var fine = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  var glow = document.getElementById('cursorGlow');
  if (glow && fine && !reduced) {
    var gx = -400, gy = -400, tx = gx, ty = gy;
    window.addEventListener('pointermove', function (e) { tx = e.clientX; ty = e.clientY; }, { passive: true });
    (function tick() {
      gx += (tx - gx) * 0.14; gy += (ty - gy) * 0.14;
      glow.style.transform = 'translate3d(' + (gx - 220) + 'px,' + (gy - 220) + 'px,0)';
      requestAnimationFrame(tick);
    })();
  }

  var shot = document.getElementById('tiltShot');
  if (shot && fine && !reduced) {
    shot.addEventListener('pointermove', function (e) {
      var r = shot.getBoundingClientRect();
      var rx = ((e.clientY - r.top) / r.height - 0.5) * -7;
      var ry = ((e.clientX - r.left) / r.width - 0.5) * 9;
      shot.style.transform = 'perspective(1100px) rotateX(' + rx.toFixed(2) + 'deg) rotateY(' + ry.toFixed(2) + 'deg)';
    });
    shot.addEventListener('pointerleave', function () { shot.style.transform = ''; });
  }

  document.querySelectorAll('.magnetic').forEach(function (btn) {
    if (!fine || reduced) return;
    btn.addEventListener('pointermove', function (e) {
      var r = btn.getBoundingClientRect();
      var x = (e.clientX - r.left - r.width / 2) * 0.1;
      var y = (e.clientY - r.top - r.height / 2) * 0.16;
      btn.style.transform = 'translate3d(' + x.toFixed(1) + 'px,' + y.toFixed(1) + 'px,0)';
    });
    btn.addEventListener('pointerleave', function () { btn.style.transform = ''; });
  });

  var preview = document.getElementById('previewImage');
  document.querySelectorAll('[data-screen]').forEach(function (tab) {
    tab.addEventListener('click', function () {
      document.querySelectorAll('[data-screen]').forEach(function (b) { b.classList.remove('active'); });
      tab.classList.add('active');
      if (!preview) return;
      preview.classList.remove('screen-enter');
      preview.classList.add('screen-swap');
      window.setTimeout(function () {
        preview.src = tab.getAttribute('data-img');
        preview.classList.remove('screen-swap');
        preview.classList.add('screen-enter');
      }, reduced ? 0 : 120);
    });
  });
})();
