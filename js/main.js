/* KIN1 Visuals 0.8.1 — интерактив сайта: снег, меню, галерея, копирование хешей */
(function () {
  "use strict";

  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- шапка ---------- */
  var topbar = document.getElementById("topbar");
  var navToggle = document.getElementById("navToggle");

  function onScroll() {
    if (topbar) topbar.classList.toggle("scrolled", window.scrollY > 24);
  }
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  function closeMenu() {
    if (!topbar) return;
    topbar.classList.remove("open");
    if (navToggle) {
      navToggle.setAttribute("aria-expanded", "false");
      navToggle.setAttribute("aria-label", "Открыть меню");
    }
  }

  if (navToggle && topbar) {
    navToggle.addEventListener("click", function () {
      var open = topbar.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
      navToggle.setAttribute("aria-label", open ? "Закрыть меню" : "Открыть меню");
    });
    topbar.querySelectorAll(".nav a").forEach(function (a) {
      a.addEventListener("click", closeMenu);
    });
    document.addEventListener("click", function (e) {
      if (topbar.classList.contains("open") && !topbar.contains(e.target)) closeMenu();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeMenu();
    });
  }

  /* ---------- появление блоков при скролле ---------- */
  var revealEls = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window && !reduceMotion) {
    var io = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("in");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -40px 0px" }
    );
    revealEls.forEach(function (el) {
      io.observe(el);
    });
  } else {
    revealEls.forEach(function (el) {
      el.classList.add("in");
    });
  }

  /* ---------- лёгкий параллакс обложки ---------- */
  var art = document.querySelector(".hero-art");
  var shot = document.querySelector(".hero-shot");
  if (art && shot && !reduceMotion && window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
    art.addEventListener("mousemove", function (e) {
      var r = art.getBoundingClientRect();
      var dx = (e.clientX - (r.left + r.width / 2)) / r.width;
      var dy = (e.clientY - (r.top + r.height / 2)) / r.height;
      shot.style.transition = "transform 0.18s ease-out";
      shot.style.transform =
        "rotate(" + (1.4 - dx * 1.6).toFixed(2) + "deg) translate(" +
        (dx * -6).toFixed(1) + "px," + (dy * -6).toFixed(1) + "px)";
    });
    art.addEventListener("mouseleave", function () {
      shot.style.transition = "transform 0.6s cubic-bezier(0.22, 1, 0.36, 1)";
      shot.style.transform = "";
    });
  }

  /* ---------- галерея / лайтбокс ---------- */
  var galleryBtns = Array.prototype.slice.call(document.querySelectorAll(".g-item"));
  var lb = document.getElementById("lightbox");
  var lbImg = document.getElementById("lbImg");
  var lbCap = document.getElementById("lbCap");
  var lbClose = document.getElementById("lbClose");
  var lbPrev = document.getElementById("lbPrev");
  var lbNext = document.getElementById("lbNext");
  var current = 0;

  function showSlide(i) {
    if (!galleryBtns.length) return;
    current = (i + galleryBtns.length) % galleryBtns.length;
    var btn = galleryBtns[current];
    var img = btn.querySelector("img");
    var cap = btn.getAttribute("data-title") || (img ? img.alt : "");
    lbImg.src = btn.getAttribute("data-full") || (img ? img.src : "");
    lbImg.alt = cap;
    lbCap.textContent = cap + (galleryBtns.length > 1 ? "  ·  " + (current + 1) + " / " + galleryBtns.length : "");
  }

  if (lb && lbImg && galleryBtns.length && typeof lb.showModal === "function") {
    galleryBtns.forEach(function (btn, i) {
      btn.addEventListener("click", function () {
        showSlide(i);
        lb.showModal();
        document.documentElement.style.overflow = "hidden";
      });
    });
    var closeLb = function () {
      lb.close();
    };
    var syncScroll = function () {
      if (!lb.open) document.documentElement.style.overflow = "";
    };
    lb.addEventListener("close", syncScroll);
    lb.addEventListener("cancel", syncScroll);
    lbClose.addEventListener("click", closeLb);
    lbPrev.addEventListener("click", function () {
      showSlide(current - 1);
    });
    lbNext.addEventListener("click", function () {
      showSlide(current + 1);
    });
    lb.addEventListener("click", function (e) {
      if (e.target === lb) closeLb();
    });
    document.addEventListener("keydown", function (e) {
      if (!lb.open) return;
      if (e.key === "ArrowLeft") showSlide(current - 1);
      if (e.key === "ArrowRight") showSlide(current + 1);
    });
    // свайп на телефоне
    var touchX = null;
    lb.addEventListener("touchstart", function (e) {
      touchX = e.changedTouches[0].clientX;
    }, { passive: true });
    lb.addEventListener("touchend", function (e) {
      if (touchX === null) return;
      var dx = e.changedTouches[0].clientX - touchX;
      touchX = null;
      if (Math.abs(dx) > 48) showSlide(current + (dx < 0 ? 1 : -1));
    }, { passive: true });
  }

  /* ---------- копирование SHA-256 ---------- */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
        resolve();
      } catch (err) {
        reject(err);
      }
    });
  }

  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy") || "";
      var label = btn.querySelector(".copy-label");
      copyText(text).then(function () {
        btn.classList.add("done");
        if (label) label.textContent = "Готово";
        window.setTimeout(function () {
          btn.classList.remove("done");
          if (label) label.textContent = "Копировать";
        }, 1800);
      }).catch(function () {
        if (label) label.textContent = "Не вышло";
      });
    });
  });

  /* ---------- год в подвале ---------- */
  var yearEl = document.getElementById("year");
  if (yearEl) yearEl.textContent = String(new Date().getFullYear());

  /* ---------- снег ---------- */
  var canvas = document.getElementById("snow");
  if (!canvas || reduceMotion) {
    if (canvas) canvas.style.display = "none";
    return;
  }
  var ctx = canvas.getContext("2d");
  var flakes = [];
  var W = 0;
  var H = 0;
  var DPR = 1;
  var running = true;
  var last = 0;

  function makeFlake(randomY) {
    var depth = Math.random(); // 0 — далеко, 1 — близко
    return {
      x: Math.random() * W,
      y: randomY ? Math.random() * H : -12 - Math.random() * 40,
      r: 0.8 + depth * 2.4,
      vy: 14 + depth * 34 + Math.random() * 12, // px/сек
      sway: 10 + depth * 26,
      phase: Math.random() * Math.PI * 2,
      freq: 0.35 + Math.random() * 0.7,
      alpha: 0.22 + depth * 0.55,
      spin: (Math.random() - 0.5) * 0.9
    };
  }

  function resize() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth;
    H = window.innerHeight;
    canvas.width = Math.round(W * DPR);
    canvas.height = Math.round(H * DPR);
    canvas.style.width = W + "px";
    canvas.style.height = H + "px";
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    var count = Math.max(26, Math.min(84, Math.round((W * H) / 26000)));
    flakes = [];
    for (var i = 0; i < count; i++) flakes.push(makeFlake(true));
  }

  function drawFlake(f, t) {
    ctx.globalAlpha = f.alpha;
    ctx.fillStyle = "#eef6ff";
    ctx.beginPath();
    ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
    ctx.fill();
    if (f.r > 2.15) {
      ctx.globalAlpha = f.alpha * 0.55;
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 0.7;
      var a = t * 0.0004 * f.spin + f.phase;
      for (var k = 0; k < 3; k++) {
        var ang = a + (k * Math.PI) / 3;
        var dx = Math.cos(ang) * f.r * 2.1;
        var dy = Math.sin(ang) * f.r * 2.1;
        ctx.beginPath();
        ctx.moveTo(f.x - dx, f.y - dy);
        ctx.lineTo(f.x + dx, f.y + dy);
        ctx.stroke();
      }
    }
  }

  function frame(t) {
    if (!running) return;
    if (!last) last = t;
    var dt = Math.min(0.05, (t - last) / 1000);
    last = t;
    ctx.clearRect(0, 0, W, H);
    for (var i = 0; i < flakes.length; i++) {
      var f = flakes[i];
      f.y += f.vy * dt;
      f.x += Math.sin(f.phase + t * 0.001 * f.freq) * f.sway * dt + f.vy * 0.12 * dt;
      if (f.y > H + 14) {
        flakes[i] = makeFlake(false);
        continue;
      }
      if (f.x < -20) f.x = W + 16;
      if (f.x > W + 20) f.x = -16;
      drawFlake(f, t);
    }
    ctx.globalAlpha = 1;
    window.requestAnimationFrame(frame);
  }

  function onVisibility() {
    if (document.hidden) {
      running = false;
    } else if (!running) {
      running = true;
      last = 0;
      window.requestAnimationFrame(frame);
    }
  }

  window.addEventListener("resize", resize, { passive: true });
  document.addEventListener("visibilitychange", onVisibility);
  resize();
  window.requestAnimationFrame(frame);
})();
