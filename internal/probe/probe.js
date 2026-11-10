"use strict";
(() => {
  const btn = document.getElementById("start");
  if (!btn || !window.fetch || !window.ReadableStream) return;
  btn.hidden = false;
  const fill = document.getElementById("fill");
  const status = document.getElementById("status");
  const STALL_MS = 20000;
  const fmt = (n) => n < 1048576 ? (n / 1024).toFixed(1) + " КБ" : (n / 1048576).toFixed(1) + " МБ";

  btn.addEventListener("click", async () => {
    const mb = Number(btn.dataset.mb);
    const total = mb * 1048576;
    btn.disabled = true;
    status.className = "";
    status.textContent = "Идёт передача…";
    fill.style.width = "0";
    const ctrl = new AbortController();
    const start = performance.now();
    let got = 0, last = start, stalled = false;
    const watch = setInterval(() => {
      if (performance.now() - last > STALL_MS) { stalled = true; ctrl.abort(); }
    }, 1000);
    try {
      const res = await fetch("/test?mb=" + mb, { cache: "no-store", signal: ctrl.signal });
      if (!res.ok) throw new Error(await res.text());
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        got += value.length;
        last = performance.now();
        fill.style.width = (100 * got / total).toFixed(1) + "%";
        const sec = (last - start) / 1000;
        status.textContent = `${fmt(got)} из ${mb} МБ · ${(got * 8 / 1e6 / Math.max(sec, 0.001)).toFixed(1)} Мбит/с`;
      }
      const sec = (performance.now() - start) / 1000;
      if (got >= total) fill.style.width = "100%";
      status.className = got >= total ? "ok" : "bad";
      status.textContent = got >= total
        ? `Дошло всё: ${mb} МБ за ${sec.toFixed(1)} с, ${(got * 8 / 1e6 / sec).toFixed(1)} Мбит/с`
        : `Соединение закрылось на ${fmt(got)} из ${mb} МБ`;
    } catch (e) {
      status.className = "bad";
      const at = ((last - start) / 1000).toFixed(1);
      status.textContent = stalled
        ? `Передача встала на ${fmt(got)} (через ${at} с) и не продолжилась ${STALL_MS / 1000} с`
        : `Ошибка на ${fmt(got)}: ${e.message || e}`;
    } finally {
      clearInterval(watch);
      btn.disabled = false;
      btn.textContent = "Повторить";
    }
  });
})();
