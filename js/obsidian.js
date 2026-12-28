(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const menuBtn = $('#menuBtn'), nav = $('#nav');
  menuBtn.addEventListener('click', () => {
    const open = nav.classList.toggle('open');
    menuBtn.setAttribute('aria-expanded', String(open));
  });
  nav.querySelectorAll('a').forEach(a => a.addEventListener('click', () => {
    nav.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false');
  }));

  // Subtle hero tilt.
  const heroCard = $('#heroCard');
  if (window.matchMedia('(hover:hover) and (pointer:fine)').matches && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    heroCard.addEventListener('pointermove', e => {
      const r = heroCard.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - .5, y = (e.clientY - r.top) / r.height - .5;
      heroCard.style.transform = `perspective(1200px) rotateY(${x * 9}deg) rotateX(${-y * 7}deg)`;
    });
    heroCard.addEventListener('pointerleave', () => { heroCard.style.transform = ''; });
  }

  // Studio modes and real controls.
  const canvas = $('#demoCanvas'), box = document.querySelector('.esp-box'), enemy = $('#targetDummy');
  canvas.classList.add('mode-esp');
  $$('.tabs button').forEach(btn => btn.addEventListener('click', () => {
    const mode = btn.dataset.mode;
    $$('.tabs button').forEach(b => b.classList.toggle('active', b === btn));
    $$('.control-view').forEach(p => p.classList.toggle('active', p.dataset.panel === mode));
    canvas.className = 'demo-canvas mode-' + mode;
    $('#fovRing').style.opacity = mode === 'aim' ? '1' : '0';
  }));
  $('#espRange').addEventListener('input', e => {
    const v = Number(e.target.value); $('#espVal').textContent = v + '%';
    box.style.borderColor = `rgba(244,196,82,${v / 100})`; box.style.background = `rgba(244,196,82,${v * .0008})`;
  });
  $('#distRange').addEventListener('input', e => {
    const v = Number(e.target.value); $('#distVal').textContent = v + ' м';
    enemy.style.transform = `scale(${Math.max(.65, 1.2 - v / 420)})`;
  });
  $('#fovRange').addEventListener('input', e => {
    const v = Number(e.target.value); $('#fovVal').textContent = v + ' px';
    $('#fovRing').style.width = $('#fovRing').style.height = (v * 2) + 'px';
  });
  $$('.skin-list button').forEach(btn => btn.addEventListener('click', () => {
    $$('.skin-list button').forEach(b => b.classList.toggle('active', b === btn));
    $('#skinName').textContent = btn.dataset.skin;
    $('#paintId').textContent = 'Paint Kit #' + btn.dataset.id;
    $('#weaponPreview').style.background = `linear-gradient(135deg, ${btn.dataset.paint}, #1e1822)`;
  }));
  canvas.addEventListener('click', e => {
    if (!canvas.classList.contains('mode-aim')) return;
    const r = canvas.getBoundingClientRect();
    enemy.style.left = ((e.clientX - r.left) / r.width * 100) + '%';
    enemy.style.top = Math.max(5, (e.clientY - r.top) / r.height * 100 - 15) + '%';
  });

  // Setup wizard step preview.
  const wizardInfo = [
    ['Добро пожаловать', 'Семь отдельных экранов мастера с кнопками «Назад», «Далее» и «Отмена».'],
    ['Лицензия', 'Текст условий и обязательный чекбокс принятия перед переходом дальше.'],
    ['Папка установки', 'Проверка пути, поле ввода и системный диалог «Обзор…».'],
    ['Компоненты', 'Ярлык на рабочем столе, меню «Пуск» и запуск после установки.'],
    ['Готово к установке', 'Полная сводка пути и выбранных задач до начала копирования.'],
    ['Установка', 'Копирование, SHA-256, регистрация в системе и журнал стадий.'],
    ['Завершение', 'Кнопка открытия папки и корректное закрытие мастера.']
  ];
  $$('#wizardSteps button').forEach(btn => btn.addEventListener('click', () => {
    const i = Number(btn.dataset.wstep);
    $$('#wizardSteps button').forEach(b => b.classList.toggle('active', b === btn));
    $('#wkNum').textContent = String(i + 1).padStart(2, '0');
    $('#wkTitle').textContent = wizardInfo[i][0]; $('#wkDesc').textContent = wizardInfo[i][1];
  }));

  // Screenshot modal.
  const modal = $('#shotModal');
  $$('[data-shot]').forEach(btn => btn.addEventListener('click', () => {
    $('#shotFull').src = btn.dataset.shot; modal.showModal(); document.documentElement.style.overflow = 'hidden';
  }));
  const closeShot = () => { if (modal.open) modal.close(); document.documentElement.style.overflow = ''; };
  $('#shotClose').addEventListener('click', closeShot);
  modal.addEventListener('close', () => { document.documentElement.style.overflow = ''; });
  modal.addEventListener('cancel', () => { document.documentElement.style.overflow = ''; });
  modal.addEventListener('click', e => { if (e.target === modal) closeShot(); });

  // Hash copy.
  $$('[data-copy-hash]').forEach(btn => btn.addEventListener('click', async () => {
    const key = btn.dataset.copyHash;
    const text = document.querySelector(`[data-hash="${key}"]`).textContent.trim();
    try {
      await navigator.clipboard.writeText(text); btn.textContent = 'Готово';
      setTimeout(() => { btn.textContent = 'Копировать'; }, 1500);
    } catch { btn.textContent = 'Выдели хеш'; }
  }));
})();
