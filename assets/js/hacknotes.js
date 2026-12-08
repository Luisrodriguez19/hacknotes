/* HackNotes — mejoras de interfaz (sin dependencias).
   Seguridad: todo texto dinámico entra por textContent / propiedades del DOM;
   los parámetros de URL se validan contra los valores que ya existen en la página. */
(function () {
  'use strict';

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  /* ── barra de progreso de lectura (solo en posts con ficha) ── */
  function buildProgress() {
    var content = document.querySelector('.page__content');
    if (!content || !document.querySelector('.hn-ficha')) return;
    var bar = el('div', 'hn-progress'); bar.setAttribute('aria-hidden', 'true');
    document.body.appendChild(bar);
    var ticking = false;
    function update() {
      ticking = false;
      var r = content.getBoundingClientRect();
      var total = r.height - window.innerHeight * 0.6;
      var done = Math.min(1, Math.max(0, (-r.top + window.innerHeight * 0.2) / (total > 0 ? total : 1)));
      bar.style.width = (done * 100).toFixed(1) + '%';
    }
    window.addEventListener('scroll', function () { if (!ticking) { ticking = true; requestAnimationFrame(update); } }, { passive: true });
    update();
  }

  /* ── bloques de código: etiqueta de lenguaje + botón copiar ── */
  function enhanceCode() {
    all('div.highlighter-rouge, figure.highlight').forEach(function (blk) {
      if (blk.querySelector('.hn-codebar')) return;
      var m = (blk.className || '').match(/language-([\w+-]+)/);
      var lang = m ? m[1] : 'text';
      var bar = el('div', 'hn-codebar');
      bar.appendChild(el('span', null, lang === 'plaintext' ? 'text' : lang));
      var btn = el('button', 'hn-copy', 'Copiar'); btn.type = 'button'; btn.setAttribute('aria-label', 'Copiar código');
      btn.addEventListener('click', function () {
        var code = blk.querySelector('code') || blk.querySelector('pre');
        var txt = code ? code.textContent : '';
        function done(ok) { btn.textContent = ok ? 'Copiado ✓' : 'Error'; btn.classList.toggle('ok', ok); setTimeout(function () { btn.textContent = 'Copiar'; btn.classList.remove('ok'); }, 1600); }
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(function () { done(true); }, function () { done(false); });
        else done(false);
      });
      bar.appendChild(btn);
      blk.insertBefore(bar, blk.firstChild);
    });
  }

  /* ── tablas responsivas ── */
  function wrapTables() {
    all('.page__content table').forEach(function (t) {
      if (t.parentNode.classList.contains('hn-tablewrap')) return;
      var w = el('div', 'hn-tablewrap'); t.parentNode.insertBefore(w, t); w.appendChild(t);
    });
  }

  /* ── pestañas Ataque / Detección / Mitigación ── */
  function initTabs() {
    all('[data-pt]').forEach(function (pt) {
      pt.classList.add('js');
      var tabs = all('[role="tab"]', pt), panes = all('.hn-pt__pane', pt);
      function show(p) {
        tabs.forEach(function (t) { t.setAttribute('aria-selected', String(t.getAttribute('data-p') === p)); });
        panes.forEach(function (x) { x.hidden = x.getAttribute('data-p') !== p; });
      }
      tabs.forEach(function (t) { t.addEventListener('click', function () { show(t.getAttribute('data-p')); }); });
      show('a');
    });
  }

  /* ── filtros del home: búsqueda + categoría + plataforma + táctica + tag ──
     OR dentro de una faceta, AND entre facetas. Estado compartible por URL (?q=&cat=&plat=&tac=&tag=).
     Los valores de la URL solo se aceptan si existen en las tarjetas (allowlist). */
  function initFilters() {
    var box = document.getElementById('hn-filters');
    if (!box) return;
    var cards = all('.hn-card'), q = document.getElementById('hn-q');
    var count = document.getElementById('hn-count'), clear = document.getElementById('hn-clear'), clear2 = document.getElementById('hn-clear2');
    var empty = document.getElementById('hn-empty'), active = document.getElementById('hn-active');
    var toggle = document.getElementById('hn-toggle'), panel = document.getElementById('hn-facets'), badge = document.getElementById('hn-badge');
    var FACETS = ['cat', 'plat', 'tac', 'tag'], LABELS = { cat: 'Categoría', plat: 'Plataforma', tac: 'Táctica', tag: 'Tag' };
    var state = { cat: [], plat: [], tac: [], tag: [] };

    function reset() { state = { cat: [], plat: [], tac: [], tag: [] }; q.value = ''; apply(); }
    function setPanel(open) { panel.hidden = !open; toggle.setAttribute('aria-expanded', String(open)); }

    function apply() {
      var words = (q.value || '').toLowerCase().split(/\s+/).filter(Boolean), shown = 0;
      cards.forEach(function (c) {
        var ok = words.every(function (w) { return (c.getAttribute('data-q') || '').indexOf(w) > -1; });
        FACETS.forEach(function (f) {
          if (!ok || !state[f].length) return;
          var vals = (c.getAttribute('data-' + f) || '').split('|');
          ok = state[f].some(function (v) { return vals.indexOf(v) > -1; });
        });
        c.hidden = !ok; if (ok) shown++;
      });
      all('.fchip', box).forEach(function (b) {
        var f = b.parentNode.getAttribute('data-facet');
        b.setAttribute('aria-pressed', String(state[f].indexOf(b.getAttribute('data-value')) > -1));
      });

      // etiquetas de filtros activos (removibles)
      active.textContent = '';
      var n = 0;
      FACETS.forEach(function (f) {
        state[f].forEach(function (v) {
          n++;
          var b = el('button', null, LABELS[f] + ': ' + v); b.type = 'button'; b.setAttribute('aria-label', 'Quitar filtro ' + LABELS[f] + ' ' + v);
          b.addEventListener('click', function () { state[f].splice(state[f].indexOf(v), 1); apply(); });
          active.appendChild(b);
        });
      });
      badge.textContent = String(n); badge.hidden = n === 0;
      var any = n > 0 || words.length > 0;
      count.textContent = any ? ('Mostrando ' + shown + ' de ' + cards.length) : (cards.length + ' writeups');
      clear.hidden = !any; empty.hidden = shown !== 0;

      try {
        var u = new URL(location.href); u.search = '';
        if (q.value.trim()) u.searchParams.set('q', q.value.trim());
        FACETS.forEach(function (f) { if (state[f].length) u.searchParams.set(f, state[f].join('|')); });
        history.replaceState(null, '', u);
      } catch (e) { /* ignore */ }
    }

    all('.fchip', box).forEach(function (b) {
      b.addEventListener('click', function () {
        var f = b.parentNode.getAttribute('data-facet'), v = b.getAttribute('data-value'), i = state[f].indexOf(v);
        if (i > -1) state[f].splice(i, 1); else state[f].push(v);
        apply();
      });
    });
    toggle.addEventListener('click', function () { setPanel(panel.hidden); });
    q.addEventListener('input', apply);
    clear.addEventListener('click', reset);
    if (clear2) clear2.addEventListener('click', reset);

    // estado inicial desde la URL, solo con valores que existen en las tarjetas
    try {
      var p = new URLSearchParams(location.search);
      if (p.get('q')) q.value = p.get('q').slice(0, 80);
      FACETS.forEach(function (f) {
        var valid = {};
        cards.forEach(function (c) { (c.getAttribute('data-' + f) || '').split('|').forEach(function (v) { if (v) valid[v] = true; }); });
        (p.get(f) || '').split('|').forEach(function (v) { if (valid[v] && state[f].indexOf(v) < 0) state[f].push(v); });
      });
    } catch (e) { /* ignore */ }
    apply();
    if (FACETS.some(function (f) { return state[f].length; })) setPanel(true);
  }

  function init() { enhanceCode(); wrapTables(); initTabs(); buildProgress(); initFilters(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
