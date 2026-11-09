// AMNEZIA LXST panel: small enhancements and the starfield.
// Every page works without JavaScript; the CSP allows only this file.
"use strict";

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---------- forms ----------

document.addEventListener("submit", (e) => {
  const msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});

document.addEventListener("click", async (e) => {
  const sel = e.target.dataset && e.target.dataset.copy;
  if (!sel) return;
  const el = document.querySelector(sel);
  if (!el) return;
  try {
    await navigator.clipboard.writeText(el.value || el.textContent);
    const old = e.target.textContent;
    e.target.textContent = "Скопировано ✦";
    setTimeout(() => (e.target.textContent = old), 1500);
  } catch {
    el.select && el.select();
  }
});

// ---------- theme switch ----------

function currentTheme() {
  return document.documentElement.dataset.theme === "nebula" ? "nebula" : "black";
}

document.addEventListener("click", (e) => {
  if (!e.target.closest || !e.target.closest("[data-theme-toggle]")) return;
  const next = currentTheme() === "black" ? "nebula" : "black";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("awgp-theme", next); } catch {}
  document.dispatchEvent(new CustomEvent("awgp-theme"));
});

// ---------- live stats on the clients page ----------

(function liveStats() {
  const rows = document.querySelectorAll("table.clients tr[data-id]");
  if (!rows.length) return;
  const base = document.body.dataset.base;
  async function refresh() {
    try {
      const res = await fetch(base + "api/clients", { credentials: "same-origin" });
      if (!res.ok) return;
      for (const c of await res.json()) {
        const row = document.querySelector(`tr[data-id="${Number(c.id)}"]`);
        if (!row) continue;
        for (const f of ["rx", "tx", "last_handshake", "endpoint"]) {
          const cell = row.querySelector(`[data-f="${f}"]`);
          if (cell) cell.textContent = c[f];
        }
        const dot = row.querySelector('[data-f="online"]');
        if (dot) dot.classList.toggle("on", c.online);
      }
    } catch {}
  }
  setInterval(refresh, 10000);
})();

// ---------- light that follows the cursor on cards, ripples on buttons ----------

document.addEventListener("pointermove", (e) => {
  const card = e.target.closest && e.target.closest(".card");
  if (!card) return;
  const r = card.getBoundingClientRect();
  card.style.setProperty("--mx", `${e.clientX - r.left}px`);
  card.style.setProperty("--my", `${e.clientY - r.top}px`);
});

document.addEventListener("pointerdown", (e) => {
  if (reduceMotion) return;
  const btn = e.target.closest && e.target.closest("button, .btn");
  if (!btn) return;
  const r = btn.getBoundingClientRect();
  const size = Math.max(r.width, r.height);
  const s = document.createElement("span");
  s.className = "ripple";
  s.style.width = s.style.height = `${size}px`;
  s.style.left = `${e.clientX - r.left - size / 2}px`;
  s.style.top = `${e.clientY - r.top - size / 2}px`;
  btn.appendChild(s);
  setTimeout(() => s.remove(), 650);
});

// ---------- starfield ----------

(function starfield() {
  const canvas = document.createElement("canvas");
  canvas.id = "space";
  canvas.setAttribute("aria-hidden", "true");
  document.body.prepend(canvas);
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const PALETTES = {
    nebula: {
      stars: [
        [255, 255, 255], [255, 255, 255], [255, 255, 255],
        [190, 220, 255], [170, 200, 255],   // blue giants
        [255, 225, 170],                    // gold
        [255, 190, 235],                    // pink
      ],
      link: "140,230,255",
      tail: "150,230,255",
    },
    black: {
      stars: [
        [255, 255, 255], [255, 255, 255], [255, 255, 255], [255, 255, 255],
        [225, 232, 255],                    // faint blue-white
        [255, 244, 225],                    // faint warm
      ],
      link: "255,255,255",
      tail: "255,255,255",
    },
  };
  let pal = PALETTES[currentTheme()];
  let COLORS = pal.stars;
  let w = 0, h = 0, dpr = 1;
  let stars = [];
  let sparks = [];      // particles from the cursor and clicks
  let shooting = [];
  const mouse = { x: -1e4, y: -1e4, tx: 0, ty: 0, px: 0, py: 0, active: false };

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const count = Math.min(520, Math.round((w * h) / 3200));
    stars = Array.from({ length: count }, () => {
      const depth = Math.random() ** 1.8;             // most stars far away
      return {
        x: Math.random() * w,
        y: Math.random() * h,
        depth,
        r: 0.35 + depth * 1.6,
        c: COLORS[(Math.random() * COLORS.length) | 0],
        phase: Math.random() * Math.PI * 2,
        speed: 0.6 + Math.random() * 2.2,
        base: 0.35 + Math.random() * 0.55,
        flare: 0,                                     // brightened by the cursor
      };
    });
    recolor();
    if (reduceMotion) draw(0);
  }

  // the black theme is sparser and dimmer; the nebula one is colourful
  function recolor() {
    pal = PALETTES[currentTheme()];
    COLORS = pal.stars;
    const black = currentTheme() === "black";
    for (const s of stars) {
      s.c = COLORS[(Math.random() * COLORS.length) | 0];
      s.base = (0.35 + Math.random() * 0.55) * (black ? 0.85 : 1);
    }
  }
  document.addEventListener("awgp-theme", () => { recolor(); if (reduceMotion) draw(0); });

  window.addEventListener("resize", resize);
  window.addEventListener("pointermove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
    mouse.active = true;
    if (reduceMotion) return;
    // a few sparkles behind the cursor
    const moved = Math.hypot(e.movementX || 0, e.movementY || 0);
    if (moved > 2 && sparks.length < 160) {
      for (let i = 0; i < Math.min(3, moved / 6); i++) {
        sparks.push({
          x: e.clientX, y: e.clientY,
          vx: (Math.random() - 0.5) * 0.8, vy: (Math.random() - 0.5) * 0.8 + 0.25,
          life: 1, decay: 0.012 + Math.random() * 0.02,
          r: 0.6 + Math.random() * 1.4,
          c: COLORS[(Math.random() * COLORS.length) | 0],
        });
      }
    }
  });
  document.addEventListener("pointerleave", () => { mouse.active = false; mouse.x = mouse.y = -1e4; });
  window.addEventListener("click", (e) => {
    if (reduceMotion || e.target.closest("button, a, input, select, textarea, label")) return;
    // a small supernova where you click on empty space
    for (let i = 0; i < 36; i++) {
      const a = (i / 36) * Math.PI * 2, v = 1.2 + Math.random() * 2.4;
      sparks.push({
        x: e.clientX, y: e.clientY, vx: Math.cos(a) * v, vy: Math.sin(a) * v,
        life: 1, decay: 0.015 + Math.random() * 0.015, r: 0.8 + Math.random() * 1.6,
        c: COLORS[(Math.random() * COLORS.length) | 0],
      });
    }
  });

  function spawnShootingStar() {
    const fromLeft = Math.random() < 0.5;
    const speed = 9 + Math.random() * 7;
    const angle = (Math.PI / 7) + Math.random() * (Math.PI / 9);
    shooting.push({
      x: fromLeft ? Math.random() * w * 0.6 : w * 0.4 + Math.random() * w * 0.6,
      y: -20 + Math.random() * h * 0.3,
      vx: Math.cos(angle) * speed * (fromLeft ? 1 : -1),
      vy: Math.sin(angle) * speed,
      life: 1,
    });
  }

  const HALO = 150;      // radius in which stars react to the cursor
  let last = 0, nextShot = 2500;

  function draw(t) {
    const dt = Math.min(50, t - last || 16);
    last = t;
    ctx.clearRect(0, 0, w, h);

    // parallax: the sky drifts a little against the cursor
    if (mouse.active) {
      mouse.tx = (mouse.x / w - 0.5) * -28;
      mouse.ty = (mouse.y / h - 0.5) * -20;
    }
    mouse.px += (mouse.tx - mouse.px) * 0.05;
    mouse.py += (mouse.ty - mouse.py) * 0.05;

    const near = [];
    for (const s of stars) {
      const x = s.x + mouse.px * s.depth;
      const y = s.y + mouse.py * s.depth;
      const d = Math.hypot(x - mouse.x, y - mouse.y);
      const target = d < HALO ? 1 - d / HALO : 0;
      s.flare += (target - s.flare) * 0.08;

      const tw = reduceMotion ? 1 : 0.65 + 0.35 * Math.sin(t * 0.001 * s.speed + s.phase);
      const a = Math.min(1, s.base * tw + s.flare * 0.9);
      const r = s.r * (1 + s.flare * 1.8);
      const [cr, cg, cb] = s.c;

      if (s.flare > 0.05 || s.r > 1.4) {               // glow for big or lit stars
        const g = ctx.createRadialGradient(x, y, 0, x, y, r * 6);
        g.addColorStop(0, `rgba(${cr},${cg},${cb},${a * 0.55})`);
        g.addColorStop(1, `rgba(${cr},${cg},${cb},0)`);
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(x, y, r * 6, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = `rgba(${cr},${cg},${cb},${a})`;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();

      if (s.flare > 0.35) {                             // a cross-shaped sparkle
        ctx.strokeStyle = `rgba(${cr},${cg},${cb},${(s.flare - 0.35) * 0.9})`;
        ctx.lineWidth = 0.6;
        const L = r * 5 * s.flare;
        ctx.beginPath();
        ctx.moveTo(x - L, y); ctx.lineTo(x + L, y);
        ctx.moveTo(x, y - L); ctx.lineTo(x, y + L);
        ctx.stroke();
      }
      if (s.flare > 0.2) near.push({ x, y, f: s.flare });
    }

    // constellation: link the lit stars around the cursor
    if (near.length > 1) {
      ctx.lineWidth = 0.7;
      for (let i = 0; i < near.length; i++) {
        for (let j = i + 1; j < near.length; j++) {
          const d = Math.hypot(near[i].x - near[j].x, near[i].y - near[j].y);
          if (d > 95) continue;
          const a = Math.min(near[i].f, near[j].f) * (1 - d / 95) * 0.8;
          ctx.strokeStyle = `rgba(${pal.link},${a})`;
          ctx.beginPath();
          ctx.moveTo(near[i].x, near[i].y);
          ctx.lineTo(near[j].x, near[j].y);
          ctx.stroke();
        }
      }
    }

    if (!reduceMotion) {
      // shooting stars
      nextShot -= dt;
      if (nextShot <= 0) {
        spawnShootingStar();
        nextShot = 3500 + Math.random() * 6000;
      }
      shooting = shooting.filter((m) => m.life > 0 && m.y < h + 50);
      for (const m of shooting) {
        m.x += m.vx; m.y += m.vy; m.life -= 0.012;
        const tail = ctx.createLinearGradient(m.x, m.y, m.x - m.vx * 14, m.y - m.vy * 14);
        tail.addColorStop(0, `rgba(255,255,255,${m.life})`);
        tail.addColorStop(0.3, `rgba(${pal.tail},${m.life * 0.5})`);
        tail.addColorStop(1, `rgba(${pal.tail},0)`);
        ctx.strokeStyle = tail;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.moveTo(m.x, m.y);
        ctx.lineTo(m.x - m.vx * 14, m.y - m.vy * 14);
        ctx.stroke();
      }

      // sparks
      sparks = sparks.filter((p) => p.life > 0);
      for (const p of sparks) {
        p.x += p.vx; p.y += p.vy; p.vx *= 0.97; p.vy *= 0.97; p.life -= p.decay;
        const [cr, cg, cb] = p.c;
        ctx.fillStyle = `rgba(${cr},${cg},${cb},${Math.max(0, p.life)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r * p.life + 0.2, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    if (!reduceMotion && !document.hidden) requestAnimationFrame(draw);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !reduceMotion) requestAnimationFrame(draw);
  });
  resize();
  if (!reduceMotion) requestAnimationFrame(draw);
})();
