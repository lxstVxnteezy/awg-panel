// Small enhancements; every page works without JavaScript.
"use strict";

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
    e.target.textContent = "Скопировано";
    setTimeout(() => (e.target.textContent = old), 1500);
  } catch {
    el.select && el.select();
  }
});

// Live traffic and handshake stats on the clients page.
(function liveStats() {
  const rows = document.querySelectorAll("table.clients tr[data-id]");
  if (!rows.length) return;
  const base = document.body.dataset.base;
  async function refresh() {
    try {
      const res = await fetch(base + "api/clients", { credentials: "same-origin" });
      if (!res.ok) return;
      for (const c of await res.json()) {
        const row = document.querySelector(`tr[data-id="${c.id}"]`);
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
