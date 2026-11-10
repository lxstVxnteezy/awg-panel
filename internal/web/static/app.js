// AMNEZIA LXST panel: progressive enhancements and the starfield.
// Every page works without JavaScript; the CSP allows only same-origin
// scripts, so there is no inline code anywhere.
"use strict";

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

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

// ---------- random VPN port (server settings) ----------

document.querySelectorAll("[data-random-port]").forEach((btn) => {
  const input = btn.parentElement.querySelector("input");
  btn.hidden = false;
  btn.addEventListener("click", () => {
    const n = new Uint32Array(1);
    crypto.getRandomValues(n);
    input.value = 1000 + (n[0] % 9000); // 1000-9999, as Amnezia picks
    input.focus();
  });
});

// ---------- confirmations and loading state ----------

const dialog = document.getElementById("confirm-dialog");

function askConfirm(form) {
  const body = form.dataset.confirm;
  const title = form.dataset.confirmTitle || "Подтвердите действие";
  const okLabel = form.dataset.confirmOk || "Подтвердить";
  const danger = form.hasAttribute("data-confirm-danger");
  if (!dialog || typeof dialog.showModal !== "function") {
    return Promise.resolve(window.confirm(`${title}\n\n${body}`));
  }
  dialog.querySelector("#confirm-title").textContent = title;
  dialog.querySelector("#confirm-body").textContent = body;
  const ok = dialog.querySelector("#confirm-ok");
  ok.textContent = okLabel;
  ok.classList.toggle("solid-danger", danger);
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"), { once: true });
    dialog.returnValue = "";
    dialog.showModal();
    dialog.querySelector('button[value="cancel"]').focus();
  });
}

function markLoading(form, submitter) {
  const btn = submitter || form.querySelector("button:not([type=button])");
  if (!btn) return;
  btn.classList.add("is-loading");
  btn.setAttribute("aria-busy", "true");
}

document.addEventListener("submit", async (e) => {
  const form = e.target;
  if (form.method === "dialog") return;
  if (form.dataset.confirm && form.dataset.confirmed !== "1") {
    e.preventDefault();
    const submitter = e.submitter;
    closeMenus();
    if (await askConfirm(form)) {
      form.dataset.confirmed = "1";
      markLoading(form, submitter);
      form.submit();
    }
    return;
  }
  // let the browser submit, then show the button as busy
  setTimeout(() => markLoading(form, e.submitter), 0);
});

// a page restored from the back/forward cache must not keep busy buttons
window.addEventListener("pageshow", () => {
  document.querySelectorAll(".is-loading").forEach((b) => {
    b.classList.remove("is-loading");
    b.removeAttribute("aria-busy");
  });
  document.querySelectorAll("form[data-confirmed]").forEach((f) => delete f.dataset.confirmed);
});

// ---------- menus (<details class="menu">) ----------

function closeMenus(except) {
  document.querySelectorAll("details.menu[open], details.add-client[open]").forEach((d) => {
    if (d !== except) d.open = false;
  });
}

document.addEventListener("click", (e) => {
  const inside = e.target.closest && e.target.closest("details.menu, details.add-client");
  closeMenus(inside || undefined);
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  const open = document.querySelector("details.menu[open], details.add-client[open]");
  if (open) {
    open.open = false;
    open.querySelector("summary").focus();
  }
});

document.addEventListener("toggle", (e) => {
  const d = e.target;
  if (!(d instanceof HTMLDetailsElement) || !d.open) return;
  if (d.classList.contains("add-client")) {
    const input = d.querySelector("input[name=name]");
    if (input) input.focus();
  } else if (d.classList.contains("menu")) {
    const first = d.querySelector(".menu-list a, .menu-list button");
    if (first) first.focus();
  }
}, true);

// ---------- copy and share ----------

// Shows a short confirmation on a button, then puts its own content back.
function flashLabel(btn, text) {
  if (!btn._orig) btn._orig = Array.from(btn.childNodes);
  btn.textContent = text;
  clearTimeout(btn._t);
  btn._t = setTimeout(() => { btn.replaceChildren(...btn._orig); btn._orig = null; }, 1600);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

document.addEventListener("click", async (e) => {
  const btn = e.target.closest && e.target.closest("[data-copy]");
  if (!btn) return;
  const el = document.querySelector(btn.dataset.copy);
  if (!el) return;
  if (await copyText(el.value || el.textContent)) {
    flashLabel(btn, btn.dataset.copied || "Скопировано");
  } else if (el.select) {
    el.hidden = false;
    el.select();
  }
});

document.addEventListener("click", async (e) => {
  const btn = e.target.closest && e.target.closest("[data-share]");
  if (!btn) return;
  const url = btn.dataset.share;
  if (navigator.share && window.matchMedia("(pointer: coarse)").matches) {
    try {
      await navigator.share({ title: btn.dataset.shareTitle || "VPN", url });
      return;
    } catch (err) {
      if (err && err.name === "AbortError") return;
    }
  }
  flashLabel(btn, (await copyText(url)) ? "Ссылка скопирована" : "Не удалось скопировать");
});

// ---------- search on the clients list ----------

(function search() {
  const input = document.querySelector("input[data-filter]");
  if (!input) return;
  input.closest(".search").hidden = false;
  const table = document.querySelector(input.dataset.filter);
  const empty = document.querySelector(".empty-search");
  input.addEventListener("input", () => {
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    table.querySelectorAll("tbody tr").forEach((tr) => {
      const hit = !q || tr.dataset.search.toLowerCase().includes(q);
      tr.hidden = !hit;
      if (hit) shown++;
    });
    if (empty) empty.hidden = shown > 0;
  });
})();

// ---------- live stats on the clients list ----------

(function liveStats() {
  const rows = document.querySelectorAll("table.clients tr[data-id]");
  if (!rows.length) return;
  const base = document.body.dataset.base;
  async function refresh() {
    if (document.hidden) return;
    try {
      const res = await fetch(base + "api/clients", { credentials: "same-origin" });
      if (!res.ok) return;
      for (const c of await res.json()) {
        const row = document.querySelector(`tr[data-id="${Number(c.id)}"]`);
        if (!row) continue;
        const set = (f, v) => { const el = row.querySelector(`[data-f="${f}"]`); if (el) el.textContent = v; };
        set("rx", c.rx);
        set("tx", c.tx);
        set("activity", c.activity);
        set("state-text", c.state);
        const st = row.querySelector('[data-f="state"]');
        if (st && /^(ok|warn|bad|info)$/.test(c.level)) {
          st.className = `state state-${c.level}`;
          st.title = c.state_title;
        }
      }
    } catch {}
  }
  setInterval(refresh, 10000);
})();

// ---------- starfield ----------
// Sparse white stars on black. The cursor lights nearby stars and links them
// into faint constellations; nothing competes with the text.

(function starfield() {
  const canvas = document.createElement("canvas");
  canvas.id = "space";
  canvas.setAttribute("aria-hidden", "true");
  document.body.prepend(canvas);
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const PALETTES = {
    black: {
      stars: [[255, 255, 255], [255, 255, 255], [255, 255, 255], [245, 242, 236]],
      link: "255,255,255",
    },
    nebula: {
      stars: [[255, 255, 255], [255, 255, 255], [236, 228, 255], [214, 198, 250]],
      link: "214,198,250",
    },
  };
  let pal = PALETTES[currentTheme()];
  let w = 0, h = 0, dpr = 1;
  let stars = [], sparks = [], shooting = [];
  const mouse = { x: -1e4, y: -1e4, tx: 0, ty: 0, px: 0, py: 0, active: false };
  const pick = () => pal.stars[(Math.random() * pal.stars.length) | 0];

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const count = Math.min(260, Math.round((w * h) / 6500));
    stars = Array.from({ length: count }, () => {
      const depth = Math.random() ** 2;
      return {
        x: Math.random() * w, y: Math.random() * h, depth,
        r: 0.3 + depth * 1.2,
        c: pick(),
        phase: Math.random() * Math.PI * 2,
        speed: 0.5 + Math.random() * 1.8,
        base: 0.22 + Math.random() * 0.4,
        flare: 0,
      };
    });
    if (reduceMotion) draw(0);
  }

  document.addEventListener("awgp-theme", () => {
    pal = PALETTES[currentTheme()];
    for (const s of stars) s.c = pick();
    if (reduceMotion) draw(0);
  });
  window.addEventListener("resize", resize);
  window.addEventListener("pointermove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
    mouse.active = true;
    if (reduceMotion) return;
    const moved = Math.hypot(e.movementX || 0, e.movementY || 0);
    if (moved > 3 && sparks.length < 80) {
      sparks.push({
        x: e.clientX, y: e.clientY,
        vx: (Math.random() - 0.5) * 0.6, vy: (Math.random() - 0.5) * 0.6 + 0.2,
        life: 0.8, decay: 0.02 + Math.random() * 0.02, r: 0.5 + Math.random() * 0.9, c: pick(),
      });
    }
  });
  document.addEventListener("pointerleave", () => { mouse.active = false; mouse.x = mouse.y = -1e4; });

  const HALO = 140;
  let last = 0, nextShot = 6000;

  function draw(t) {
    const dt = Math.min(50, t - last || 16);
    last = t;
    ctx.clearRect(0, 0, w, h);

    if (mouse.active) {
      mouse.tx = (mouse.x / w - 0.5) * -18;
      mouse.ty = (mouse.y / h - 0.5) * -12;
    }
    mouse.px += (mouse.tx - mouse.px) * 0.05;
    mouse.py += (mouse.ty - mouse.py) * 0.05;

    const near = [];
    for (const s of stars) {
      const x = s.x + mouse.px * s.depth;
      const y = s.y + mouse.py * s.depth;
      const d = Math.hypot(x - mouse.x, y - mouse.y);
      s.flare += ((d < HALO ? 1 - d / HALO : 0) - s.flare) * 0.08;

      const tw = reduceMotion ? 1 : 0.7 + 0.3 * Math.sin(t * 0.001 * s.speed + s.phase);
      const a = Math.min(1, s.base * tw + s.flare * 0.75);
      const r = s.r * (1 + s.flare * 1.3);
      const [cr, cg, cb] = s.c;

      if (s.flare > 0.08) {
        const g = ctx.createRadialGradient(x, y, 0, x, y, r * 5);
        g.addColorStop(0, `rgba(${cr},${cg},${cb},${a * 0.45})`);
        g.addColorStop(1, `rgba(${cr},${cg},${cb},0)`);
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(x, y, r * 5, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = `rgba(${cr},${cg},${cb},${a})`;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();

      if (s.flare > 0.45) {
        ctx.strokeStyle = `rgba(${cr},${cg},${cb},${(s.flare - 0.45) * 0.7})`;
        ctx.lineWidth = 0.5;
        const L = r * 4 * s.flare;
        ctx.beginPath();
        ctx.moveTo(x - L, y); ctx.lineTo(x + L, y);
        ctx.moveTo(x, y - L); ctx.lineTo(x, y + L);
        ctx.stroke();
      }
      if (s.flare > 0.2) near.push({ x, y, f: s.flare });
    }

    if (near.length > 1) {
      ctx.lineWidth = 0.6;
      for (let i = 0; i < near.length; i++) {
        for (let j = i + 1; j < near.length; j++) {
          const d = Math.hypot(near[i].x - near[j].x, near[i].y - near[j].y);
          if (d > 110) continue;
          const a = Math.min(near[i].f, near[j].f) * (1 - d / 110) * 0.55;
          ctx.strokeStyle = `rgba(${pal.link},${a})`;
          ctx.beginPath();
          ctx.moveTo(near[i].x, near[i].y);
          ctx.lineTo(near[j].x, near[j].y);
          ctx.stroke();
        }
      }
    }

    if (!reduceMotion) {
      nextShot -= dt;
      if (nextShot <= 0) {
        const angle = Math.PI / 7 + Math.random() * (Math.PI / 9);
        const speed = 8 + Math.random() * 6;
        const fromLeft = Math.random() < 0.5;
        shooting.push({
          x: fromLeft ? Math.random() * w * 0.6 : w * 0.4 + Math.random() * w * 0.6, y: -20 + Math.random() * h * 0.25,
          vx: Math.cos(angle) * speed * (fromLeft ? 1 : -1), vy: Math.sin(angle) * speed, life: 0.8,
        });
        nextShot = 9000 + Math.random() * 12000;
      }
      shooting = shooting.filter((m) => m.life > 0 && m.y < h + 50);
      for (const m of shooting) {
        m.x += m.vx; m.y += m.vy; m.life -= 0.012;
        const tail = ctx.createLinearGradient(m.x, m.y, m.x - m.vx * 12, m.y - m.vy * 12);
        tail.addColorStop(0, `rgba(255,255,255,${m.life})`);
        tail.addColorStop(1, "rgba(255,255,255,0)");
        ctx.strokeStyle = tail;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(m.x, m.y);
        ctx.lineTo(m.x - m.vx * 12, m.y - m.vy * 12);
        ctx.stroke();
      }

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
