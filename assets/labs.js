/* Maritime Labs — shared helpers: theme, nav, tabs, glossary, quiz, progress record */
(function(){
  'use strict';
  const THEME_KEY = 'mlabs-theme';

  function applyTheme(t){
    document.documentElement.setAttribute('data-theme', t);
    document.querySelectorAll('[data-theme-toggle]').forEach(b => {
      b.innerHTML = t === 'dark' ? '☀<span class="theme-word"> Light</span>' : '☾<span class="theme-word"> Dark</span>';
      b.setAttribute('aria-label', 'Dark theme');
      b.setAttribute('aria-pressed', String(t === 'dark'));
    });
  }
  const saved = localStorage.getItem(THEME_KEY);
  applyTheme(saved || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

  function esc(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

  const Labs = {
    esc,
    init(){
      applyTheme(document.documentElement.getAttribute('data-theme'));
      document.querySelectorAll('[data-theme-toggle]').forEach(b => b.addEventListener('click', () => {
        const t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        localStorage.setItem(THEME_KEY, t); applyTheme(t);
        document.dispatchEvent(new CustomEvent('themechange'));
      }));
      // highlight nav link for the section in view
      const links = [...document.querySelectorAll('.topnav nav a[href^="#"]')];
      const targets = links.map(a => document.querySelector(a.getAttribute('href'))).filter(Boolean);
      if ('IntersectionObserver' in window && targets.length){
        const io = new IntersectionObserver(entries => {
          entries.forEach(e => { if (e.isIntersecting){
            links.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + e.target.id));
            // on narrow screens keep the active link in view inside the sideways-scrolling menu
            const act = links.find(a => a.classList.contains('active')), nav = act && act.parentElement;
            if (nav && nav.scrollWidth > nav.clientWidth) nav.scrollTo({left: Math.max(0, act.offsetLeft - nav.offsetLeft - 8), behavior: 'smooth'});
          }});
        }, {rootMargin:'-40% 0px -55% 0px'});
        targets.forEach(t => io.observe(t));
      }
    },

    /* Tabs: container has .tabs with buttons[data-tab], panels [role=tabpanel][id] */
    tabs(root){
      const btns = [...root.querySelectorAll('.tabs [role=tab]')];
      const show = id => btns.forEach(b => {
        const on = b.dataset.tab === id;
        b.setAttribute('aria-selected', String(on));
        b.tabIndex = on ? 0 : -1;
        const p = document.getElementById(b.dataset.tab); if (p) p.hidden = !on;
      });
      btns.forEach((b,i) => {
        b.addEventListener('click', () => show(b.dataset.tab));
        b.addEventListener('keydown', e => {
          if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
          const n = btns[(i + (e.key === 'ArrowRight' ? 1 : btns.length - 1)) % btns.length];
          n.focus(); show(n.dataset.tab);
        });
      });
      show(btns[0].dataset.tab);
      return show;
    },

    glossary(el, terms){
      el.innerHTML = terms.map(([t, short, def]) =>
        `<button class="flip" type="button" aria-label="${esc(t)}: flip for definition"><span class="inner">
           <span class="face front"><b>${esc(t)}</b><small>${esc(short)}</small></span>
           <span class="face back">${esc(def)}</span></span></button>`).join('');
      el.querySelectorAll('.flip').forEach(c => c.addEventListener('click', () => c.classList.toggle('flipped')));
    },

    /* questions: [{q, options:[], answer:index, why}] ; onGrade(score,total) */
    quiz(el, questions, onGrade){
      el.innerHTML = questions.map((q, i) => `<div class="quiz-q" data-i="${i}"><p>${i+1}. ${esc(q.q)}</p>${
        q.options.map((o, j) => `<label><input type="radio" name="q${i}" value="${j}"> <span>${esc(o)}</span></label>`).join('')
      }<div class="fb" aria-live="polite"></div></div>`).join('') +
      `<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap" class="no-print">
         <button class="btn primary" type="button" data-grade>Grade quiz</button>
         <button class="btn" type="button" data-reset>Reset</button>
         <strong data-score aria-live="polite"></strong></div>`;
      el.querySelector('[data-grade]').addEventListener('click', () => {
        let score = 0;
        questions.forEach((q, i) => {
          const box = el.querySelector(`.quiz-q[data-i="${i}"]`);
          const pick = box.querySelector('input:checked');
          const ok = pick && Number(pick.value) === q.answer;
          if (ok) score++;
          box.classList.toggle('correct', !!ok); box.classList.toggle('wrong', !ok);
          box.querySelector('.fb').textContent = (ok ? 'Correct. ' : pick ? 'Not quite. ' : 'No answer. ') + q.why;
        });
        el.querySelector('[data-score]').textContent = `Score: ${score} / ${questions.length}`;
        onGrade && onGrade(score, questions.length);
      });
      el.querySelector('[data-reset]').addEventListener('click', () => {
        el.querySelectorAll('input').forEach(i => i.checked = false);
        el.querySelectorAll('.quiz-q').forEach(b => { b.classList.remove('correct','wrong'); b.querySelector('.fb').textContent = ''; });
        el.querySelector('[data-score]').textContent = '';
      });
    },

    /* Simple per-lab record stored in localStorage */
    record(key, defaults){
      let data;
      try { data = Object.assign({}, defaults, JSON.parse(localStorage.getItem(key) || '{}')); }
      catch { data = Object.assign({}, defaults); }
      const listeners = [];
      return {
        get data(){ return data; },
        set(patch){ Object.assign(data, patch); localStorage.setItem(key, JSON.stringify(data)); listeners.forEach(f => f(data)); },
        onChange(f){ listeners.push(f); },
        clear(){ data = Object.assign({}, defaults); localStorage.removeItem(key); listeners.forEach(f => f(data)); },
        download(filename){
          const blob = new Blob([JSON.stringify(data, null, 2)], {type:'application/json'});
          const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        },
        load(file){
          return file.text().then(t => { const d = JSON.parse(t); this.set(d); });
        }
      };
    }
  };
  window.Labs = Labs;
  document.addEventListener('DOMContentLoaded', () => Labs.init());
})();
